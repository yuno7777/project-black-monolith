import { withTenantDb } from "@/lib/db";
import { actionDigest, readIssue, TriageError, writeIssue, type GitHubAction, type githubConfig, type Workload } from "@/lib/github-triage";
import type { GitHubReviewQueue } from "@/lib/github-review-queue";
import { currentGitHubPolicy, githubPolicyDecision, lockGitHubPolicy } from "@/lib/github-policy";
import { lockSession, revokeSession, sessionRevokedIn } from "@/lib/incident-store";

type Status = "pending" | "denied" | "dispatching" | "succeeded" | "failed" | "uncertain" | "expired" | "revoked";
type TriageRow = {
  id: string;
  tenant_id: string;
  agent_id: string;
  session_id: string;
  repository: string;
  issue: number;
  kind: GitHubAction["kind"];
  value: string;
  digest: string;
  status: Status;
  expired: boolean;
  created_at: Date;
  reconciliation_outcome: "applied" | "not_applied" | null;
};

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const activeSessionRevokedAt = `(select r.revoked_at from monolith.revoked_sessions r
  where r.tenant_id = actions.tenant_id and r.agent_id = actions.agent_id
    and r.session_id = actions.session_id and r.restored_at is null)`;
const canReconcile = `(reconciliation_outcome is null and status in ('uncertain', 'dispatching')
  and (status = 'uncertain' or reviewed_at < statement_timestamp() - interval '1 minute'))`;
const reviewQueueFilter: Record<GitHubReviewQueue, string> = {
  all: "",
  pending: `and status = 'pending' and expires_at > statement_timestamp()
    and ${activeSessionRevokedAt} is null`,
  verification: `and ${canReconcile}`,
};

export function triageId(value: unknown): string {
  if (typeof value !== "string" || !UUID.test(value)) throw new TriageError(422, "an action UUID is required");
  return value;
}

export async function proposeAction(workload: Workload, requestId: string, repository: string, issue: number, action: GitHubAction) {
  const { tenant, agent, session } = workload;
  const digest = actionDigest(workload, repository, issue, action);
  return withTenantDb(tenant, async (db) => {
    await lockSession(db, tenant, agent, session);
    if (await sessionRevokedIn(db, tenant, agent, session)) throw new TriageError(403, "workload session is revoked");
    await lockGitHubPolicy(db, tenant, agent);
    const { policy } = await currentGitHubPolicy(db, tenant, agent);
    if (githubPolicyDecision(policy, "propose", action.kind) === "blocked") {
      throw new TriageError(403, "the agent workflow policy blocks this proposal");
    }
    const inserted = await db.query<TriageRow>(
      `insert into monolith.github_triage_actions
         (tenant_id, agent_id, session_id, request_id, repository, issue, kind, value, digest)
       values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       on conflict (tenant_id, agent_id, session_id, request_id) do nothing returning *`,
      [tenant, agent, session, requestId, repository, issue, action.kind, action.value, digest],
    );
    if (inserted.rows[0]) return inserted.rows[0];
    const existing = await db.query<TriageRow>(
      `select * from monolith.github_triage_actions
        where tenant_id = $1 and agent_id = $2 and session_id = $3 and request_id = $4`,
      [tenant, agent, session, requestId],
    );
    const row = existing.rows[0];
    if (row.digest !== digest) throw new TriageError(409, "this request ID is bound to another action");
    return row;
  });
}

export function listActions(tenant: string, before?: string, queue: GitHubReviewQueue = "all", id?: string) {
  return withTenantDb(tenant, async (db) => {
    const result = await db.query<TriageRow>(
      `select actions.*, (expires_at <= statement_timestamp()) as expired,
              coalesce(${canReconcile}, false) as can_reconcile,
              ${activeSessionRevokedAt} as session_revoked_at
         from monolith.github_triage_actions actions where tenant_id = $1
          and ($2::uuid is null or (created_at, id) < (
            select created_at, id from monolith.github_triage_actions where tenant_id = $1 and id = $2
          )) and ($3::uuid is null or id=$3) ${reviewQueueFilter[queue]}
        order by created_at desc, id desc limit 51`, [tenant, before ?? null, id ?? null],
    );
    const rows = result.rows.slice(0, 50);
    return {
      actions: rows.map((row) => row.status === "pending" && row.expired ? { ...row, status: "expired" } : row),
      next: result.rows.length > rows.length ? rows.at(-1)?.id : null,
    };
  });
}

export function readActionEvidence(tenant: string, id: string) {
  return withTenantDb(tenant, async (db) => {
    const result = await db.query<Record<string, unknown>>(
      `select id, tenant_id, agent_id, session_id, repository, issue, kind, digest,
              case when status = 'pending' and expires_at <= statement_timestamp()
                then 'expired' else status end as status,
              status as recorded_status, created_at, expires_at, reviewer, reviewed_at,
              finished_at, github_status, github_comment_id, blocked_by_workflow_policy,
              reconciliation_outcome, reconciled_by, reconciled_at,
              ${activeSessionRevokedAt} as session_revoked_at
         from monolith.github_triage_actions actions where tenant_id = $1 and id = $2`,
      [tenant, id],
    );
    const action = result.rows[0];
    if (!action) throw new TriageError(404, "action not found");
    return action;
  });
}

export async function revokeActionSession(tenant: string, id: string, digest: string, reviewer: string) {
  const row = await withTenantDb(tenant, async (db) => {
    const result = await db.query<TriageRow>(
      "select * from monolith.github_triage_actions where tenant_id = $1 and id = $2", [tenant, id],
    );
    return result.rows[0];
  });
  if (!row) throw new TriageError(404, "action not found");
  if (row.digest !== digest) throw new TriageError(409, "the action does not match the review");
  return revokeSession(tenant, row.agent_id, row.session_id, `Revoked from GitHub approval ${id}`, reviewer);
}

export type ReconciliationOutcome = NonNullable<TriageRow["reconciliation_outcome"]>;

export async function reconcileAction(
  tenant: string, id: string, digest: string, outcome: ReconciliationOutcome, note: string, reviewer: string,
) {
  return withTenantDb(tenant, async (db) => {
    const result = await db.query<Pick<TriageRow, "agent_id" | "session_id">>(
      "select agent_id, session_id from monolith.github_triage_actions where tenant_id = $1 and id = $2",
      [tenant, id],
    );
    const identity = result.rows[0];
    if (!identity) throw new TriageError(404, "action not found");
    await lockSession(db, tenant, identity.agent_id, identity.session_id);
    const updated = await db.query<TriageRow>(
      `update monolith.github_triage_actions
          set reconciliation_outcome = $4, reconciliation_note = $5,
              reconciled_by = $6, reconciled_at = clock_timestamp()
        where tenant_id = $1 and id = $2 and digest = $3 and reconciliation_outcome is null
          and (status = 'uncertain' or
            (status = 'dispatching' and reviewed_at < clock_timestamp() - interval '1 minute'))
        returning *`,
      [tenant, id, digest, outcome, note, reviewer],
    );
    const action = updated.rows[0];
    if (!action) throw new TriageError(409, "the action does not match an unresolved GitHub outcome");
    return action;
  });
}

export async function reviewAction(
  config: ReturnType<typeof githubConfig>, id: string, digest: string, decision: "approve" | "deny", reviewer: string,
) {
  const { tenant } = config;
  const claimed = await withTenantDb(tenant, async (db) => {
    if (decision === "approve") {
      const target = await db.query<Pick<TriageRow, "issue">>(
        "select issue from monolith.github_triage_actions where tenant_id = $1 and id = $2 and repository = $3",
        [tenant, id, config.repository],
      );
      const issue = target.rows[0]?.issue;
      if (issue !== undefined) {
        const key = JSON.stringify(["github-approval-issue", tenant, config.repository.toLowerCase(), issue]);
        await db.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [key]);
      }
    }
    const result = await db.query<TriageRow>(
      `select *, (expires_at <= clock_timestamp()) as expired from monolith.github_triage_actions
        where tenant_id = $1 and id = $2 for update`, [tenant, id],
    );
    const row = result.rows[0];
    if (!row) throw new TriageError(404, "action not found");
    if (row.digest !== digest || row.repository !== config.repository) {
      throw new TriageError(409, "the action does not match the review");
    }
    if (row.status !== "pending") throw new TriageError(409, "the action has already been decided");
    if (decision === "approve" && !row.expired) {
      const { policy } = await currentGitHubPolicy(db, tenant, row.agent_id);
      if (githubPolicyDecision(policy, "approve", row.kind, reviewer) === "blocked") {
        throw new TriageError(403, "the agent workflow policy blocks this approval");
      }
      const prior = await db.query<{ reconciliation_outcome: ReconciliationOutcome | null }>(
        `select reconciliation_outcome from monolith.github_triage_actions
          where tenant_id = $1 and id <> $2 and lower(repository) = lower($3)
            and issue = $4 and kind = $5
            and (case when kind = 'reply' then value = $6 else lower(value) = lower($6) end)
            and status in ('dispatching', 'uncertain')
            and (reconciliation_outcome is null or
              (reconciliation_outcome = 'applied' and $7 <= reconciled_at))
          order by reconciliation_outcome nulls first limit 1`,
        [tenant, id, row.repository, row.issue, row.kind, row.value, row.created_at],
      );
      if (prior.rows[0]) {
        const message = prior.rows[0].reconciliation_outcome === "applied"
          ? "A reviewer confirmed an earlier matching action in GitHub. Deny this duplicate proposal."
          : "Review the unresolved outcome for the earlier matching action before approving this proposal.";
        throw new TriageError(409, message);
      }
    }
    const status = row.expired ? "expired" : decision === "deny" ? "denied" : "dispatching";
    const updated = await db.query<TriageRow>(
      `update monolith.github_triage_actions set status = $3, reviewer = $4,
              reviewed_at = clock_timestamp(), finished_at = case when $3 <> 'dispatching' then clock_timestamp() end
        where tenant_id = $1 and id = $2 returning *`, [tenant, id, status, reviewer],
    );
    return updated.rows[0];
  });
  if (claimed.status !== "dispatching") return claimed;

  // Commit consumption before contacting GitHub. Replay after a crash can
  // inspect a dispatching record, but must never issue another write.
  return withTenantDb(tenant, async (db) => {
    await lockSession(db, tenant, claimed.agent_id, claimed.session_id);
    await lockGitHubPolicy(db, tenant, claimed.agent_id);
    const result = await db.query<TriageRow>(
      `select *, expires_at <= clock_timestamp() as expired from monolith.github_triage_actions
        where tenant_id = $1 and id = $2 for update`, [tenant, id],
    );
    const action = result.rows[0];
    if (action.status !== "dispatching" || action.reconciliation_outcome) return action;
    let status: Status = "failed";
    let forbiddenByPolicy = false;
    let githubStatus: number | null = null;
    let commentId: string | null = null;
    if (action.expired) {
      status = "expired";
    } else if (await sessionRevokedIn(db, tenant, claimed.agent_id, claimed.session_id)) {
      status = "revoked";
    } else {
      const { policy } = await currentGitHubPolicy(db, tenant, claimed.agent_id);
      forbiddenByPolicy = githubPolicyDecision(policy, "approve", claimed.kind, reviewer) === "blocked";
      let issueConfirmed = false;
      if (!forbiddenByPolicy) {
        try {
          await readIssue(config, claimed.issue);
          issueConfirmed = true;
        } catch {
          // No write was attempted.
        }
      }
      if (issueConfirmed) {
        const deadline = await db.query<{ expired: boolean }>(
          `select expires_at <= clock_timestamp() as expired from monolith.github_triage_actions
            where tenant_id = $1 and id = $2`, [tenant, id],
        );
        if (deadline.rows[0].expired) {
          status = "expired";
        } else {
          status = "uncertain";
          try {
            const outcome = await writeIssue(config, claimed.issue, { kind: claimed.kind, value: claimed.value });
            githubStatus = outcome.status;
            commentId = outcome.commentId;
            const expected = claimed.kind === "reply" ? 201 : 200;
            if (githubStatus === expected) status = "succeeded";
            else if (githubStatus >= 400 && githubStatus < 500 && githubStatus !== 408) status = "failed";
          } catch {
            // Transport or response failure can follow an accepted write.
          }
        }
      }
    }
    const updated = await db.query<TriageRow>(
      `update monolith.github_triage_actions set status = $3, finished_at = clock_timestamp(),
              github_status = $4, github_comment_id = $5, blocked_by_workflow_policy = $6
        where tenant_id = $1 and id = $2 returning *`,
      [tenant, id, status, githubStatus, commentId, forbiddenByPolicy],
    );
    return updated.rows[0];
  });
}
