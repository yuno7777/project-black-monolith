import type { PoolClient } from "pg";
import { withTenantDb } from "@/lib/db";
import { TriageError, type GitHubAction } from "@/lib/github-triage";

export const GITHUB_ACTION_KINDS = ["reply", "add_label", "remove_label"] as const;
export type GitHubPolicy = { issueReads: boolean; actions: GitHubAction["kind"][]; reviewers: string[] };
type Decision = "allowed" | "requires_approval" | "blocked";
type StoredPolicy = { revision: number; policy: GitHubPolicy | null; published_by: string | null; published_at: string | null };

const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export function policyIdentity(value: unknown): value is string {
  return typeof value === "string" && ID.test(value);
}

export function reviewerIdentity(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 128 &&
    value === value.trim() && !/[\u0000-\u001f\u007f]/.test(value);
}

export function parseGitHubPolicy(input: unknown): GitHubPolicy {
  if (!input || typeof input !== "object" || Object.keys(input).length !== 3) {
    throw new TriageError(422, "expected issue reads, actions and reviewers");
  }
  const fields = input as Record<string, unknown>;
  const { issueReads, actions, reviewers } = fields;
  if (typeof issueReads !== "boolean" || !Array.isArray(actions) || !Array.isArray(reviewers) ||
      actions.length > GITHUB_ACTION_KINDS.length || new Set(actions).size !== actions.length ||
      actions.some(action => !GITHUB_ACTION_KINDS.includes(action)) ||
      reviewers.length > 50 || new Set(reviewers).size !== reviewers.length ||
      reviewers.some(reviewer => !reviewerIdentity(reviewer))) {
    throw new TriageError(422, "invalid workflow permissions or reviewer IDs");
  }
  return { issueReads, actions: GITHUB_ACTION_KINDS.filter(action => actions.includes(action)), reviewers: [...reviewers].sort() };
}

export function githubPolicyDecision(
  policy: GitHubPolicy | null, operation: "read" | "propose" | "approve",
  action?: GitHubAction["kind"], reviewer?: string,
): Decision {
  if (operation === "read") return policy?.issueReads === false ? "blocked" : "allowed";
  if (policy && (!action || !policy.actions.includes(action))) return "blocked";
  if (operation === "approve" && policy && (!reviewer || !policy.reviewers.includes(reviewer))) return "blocked";
  return operation === "propose" ? "requires_approval" : "allowed";
}

export function previewGitHubPolicy(current: GitHubPolicy | null, draft: GitHubPolicy, reviewer: string) {
  const checks = [
    { operation: "read" as const },
    ...GITHUB_ACTION_KINDS.flatMap(action => [
      { operation: "propose" as const, action }, { operation: "approve" as const, action, reviewer },
    ]),
  ];
  return checks.map(check => {
    const action = "action" in check ? check.action : undefined;
    return {
      ...check,
      current: githubPolicyDecision(current, check.operation, action, reviewer),
      draft: githubPolicyDecision(draft, check.operation, action, reviewer),
    };
  });
}

export async function currentGitHubPolicy(db: PoolClient, tenant: string, agent: string): Promise<StoredPolicy> {
  const { rows: [row] } = await db.query<StoredPolicy>(
    `select revision,policy,published_by,published_at from monolith.github_workflow_policies
       where tenant_id=$1 and agent_id=$2 order by revision desc limit 1`, [tenant, agent],
  );
  return row ?? { revision: 0, policy: null, published_by: null, published_at: null };
}

export function readGitHubPolicy(tenant: string, agent: string) {
  return withTenantDb(tenant, db => currentGitHubPolicy(db, tenant, agent));
}

export async function lockGitHubPolicy(db: PoolClient, tenant: string, agent: string, exclusive = false) {
  const key = JSON.stringify(["github-workflow-policy", tenant, agent]);
  if (exclusive) await db.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [key]);
  else await db.query("select pg_advisory_xact_lock_shared(hashtextextended($1, 0))", [key]);
}

export function publishGitHubPolicy(tenant: string, agent: string, actor: string, policy: GitHubPolicy, expected: number) {
  return withTenantDb(tenant, async db => {
    await lockGitHubPolicy(db, tenant, agent, true);
    const current = await currentGitHubPolicy(db, tenant, agent);
    if (current.revision !== expected) throw new TriageError(409, "workflow policy changed; preview the latest revision");
    const { rows: [record] } = await db.query<StoredPolicy>(
      `insert into monolith.github_workflow_policies (tenant_id,agent_id,revision,policy,published_by)
       values ($1,$2,$3,$4,$5) returning revision,policy,published_by,published_at`,
      [tenant, agent, expected + 1, policy, actor],
    );
    return record;
  });
}
