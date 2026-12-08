import { createHash } from "node:crypto";
import type { PoolClient } from "pg";
import {
  BUSINESS_TEMPLATES, DEFAULT_BUSINESS_POLICY, evaluateBusinessAction,
  parseBusinessAction, parseBusinessPolicy, validateTemplateAction, zendeskActionTarget, zendeskTarget,
  type BusinessAction, type BusinessActionKind, type BusinessPolicy, type BusinessTemplateId,
} from "@/lib/business-policy";
import { businessAssignmentRoster, usesZendeskConnector, zendeskWorkloadTicket } from "@/lib/business-connector";
import { rehearseBusinessHistory, type HistoricalProposal, type HistoricalRehearsal } from "@/lib/business-history-rehearsal";
import { withTenantDb } from "@/lib/db";
import { TriageError, type Workload } from "@/lib/github-triage";
import { lockSession, sessionRevokedIn } from "@/lib/incident-store";

const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const EFFECTIVE_STATUS = `case
  when status='pending' and expires_at<=now() then 'expired'
  when status='dispatching' and reviewed_at<now()-interval '1 minute' then 'uncertain'
  else status end`;
const OPEN_DEADLINE = `(d.status='pending' and d.expires_at>statement_timestamp()
  and not exists(select 1 from monolith.revoked_sessions r
    where r.tenant_id=d.tenant_id and r.agent_id=d.agent_id and r.session_id=d.session_id and r.restored_at is null))`;
const DUE_SOON = `(${OPEN_DEADLINE} and d.expires_at<=statement_timestamp()+interval '5 minutes')`;
const OPEN_ESCALATION = `(${OPEN_DEADLINE} and d.escalated_at is not null)`;
const CASE_EVIDENCE_LIMIT = 250;
type Status = "pending" | "dispatching" | "denied" | "changes_requested" | "succeeded" |
  "failed" | "uncertain" | "expired" | "stale" | "revoked";

export type BusinessDecision = {
  id: string; case_id: string; template_id: BusinessTemplateId; agent_id: string; session_id: string;
  action: BusinessAction; digest: string; reviewer_team: string; reason: string; status: Status;
  reviewer: string | null; reference: string | null; created_at: string; expires_at: string; reviewed_at: string | null;
  escalated_at: string | null; escalated_by: string | null;
  required_approvals: 1 | 2; first_approved_by: string | null; first_approved_at: string | null;
};

export type BusinessAgent = {
  agent_id: string; owner: string; allowed_kinds: BusinessActionKind[]; paused: boolean; practice_only: boolean;
  zendesk_tickets: string[];
  daily_write_limit: number | null; writes_reserved_today: number;
  updated_at: string; last_activity: string | null;
};

type Activity = {
  id: string; decision_id: string | null; actor: string; event: string; note: string; created_at: string;
  handoff_from: string | null; handoff_to: string | null;
};
type Report = {
  pending: number; due_soon: number; escalated: number; denied: number; changes_requested: number; uncertain: number;
  succeeded: number; overdue: number; mean_review_seconds: number | null;
};

async function audit(db: PoolClient, tenant: string, actor: string, event: string, note: string, id?: string) {
  await db.query(`insert into monolith.business_activity (tenant_id,actor,event,note,decision_id)
    values ($1,$2,$3,$4,$5)`, [tenant, actor, event, note, id ?? null]);
}

// Configuration updates and irreversible dispatches share this lock order. Reads can
// proceed concurrently; a completed permission change always precedes the next dispatch.
async function lockConfig(db: PoolClient, tenant: string, editing = false) {
  const fn = editing ? "pg_advisory_xact_lock" : "pg_advisory_xact_lock_shared";
  await db.query(`select ${fn}(hashtextextended($1, 1))`, [tenant]);
}

async function policySnapshot(db: PoolClient, tenant: string) {
  const { rows: [row] } = await db.query<{policy: unknown; revision: number}>(
    "select policy,revision from monolith.business_policies where tenant_id=$1", [tenant],
  );
  return row ? { policy: parseBusinessPolicy(row.policy), revision: row.revision } :
    { policy: DEFAULT_BUSINESS_POLICY, revision: 0 };
}

async function currentPolicy(db: PoolClient, tenant: string): Promise<BusinessPolicy> {
  return (await policySnapshot(db, tenant)).policy;
}

async function invalidate(db: PoolClient, tenant: string, actor: string, agent?: string) {
  // A stranded dispatch may already have reached the provider. Keep it in
  // reconciliation, even when the configuration changes during recovery.
  await db.query(`with changed as (
    update monolith.business_decisions set status=case when status='pending' then 'stale' else 'uncertain' end
    where tenant_id=$1 and status in ('pending','dispatching') and ($2::text is null or agent_id=$2)
    returning id,status)
    insert into monolith.business_activity (tenant_id,decision_id,actor,event,note)
    select $1,id,$3,status,'Agent or policy configuration changed.' from changed`,
    [tenant, agent ?? null, actor]);
}

export type AgentSettings = {
  agentId: string; owner: string; allowedKinds: BusinessActionKind[]; paused: boolean;
  practiceOnly?: boolean; createOnly?: boolean; zendeskTickets?: unknown; dailyWriteLimit?: unknown;
};
export function saveBusinessAgent(tenant: string, actor: string, input: AgentSettings) {
  const kinds = new Set<string>(BUSINESS_TEMPLATES.flatMap(t => [...t.actionKinds]));
  if (typeof input.agentId !== "string" || !ID.test(input.agentId) || typeof input.owner !== "string" || !input.owner.trim() ||
      input.owner.length > 128 || input.owner.includes("\0") || typeof input.paused !== "boolean" ||
      (input.practiceOnly !== undefined && typeof input.practiceOnly !== "boolean") ||
      !Array.isArray(input.allowedKinds) || input.allowedKinds.length > kinds.size ||
      input.allowedKinds.some(kind => !kinds.has(kind)) || new Set(input.allowedKinds).size !== input.allowedKinds.length) {
    throw new TriageError(422, "invalid agent settings");
  }
  const tickets = input.zendeskTickets;
  if (tickets !== undefined && (!Array.isArray(tickets) || tickets.length > 50 ||
      tickets.some(ticket => !zendeskTarget(ticket)) || new Set(tickets).size !== tickets.length)) {
    throw new TriageError(422, "enter up to 50 distinct Zendesk ticket targets such as zendesk:sandbox:42");
  }
  const scope: string[] | null = tickets === undefined ? null : [...tickets].sort();
  const limit = input.dailyWriteLimit;
  if (limit !== undefined && limit !== null &&
      (typeof limit !== "number" || !Number.isInteger(limit) || limit < 0 || limit > 100_000)) {
    throw new TriageError(422, "daily write limit must be a whole number from 0 to 100,000 or blank");
  }
  return withTenantDb(tenant, async db => {
    await lockConfig(db, tenant, true);
    const result = await db.query(`insert into monolith.business_agents as a (tenant_id,agent_id,owner,allowed_kinds,paused,practice_only,zendesk_tickets)
      values ($1,$2,$3,$4,$5,$6,coalesce($8::text[],'{}')) on conflict (tenant_id,agent_id) do update
      set owner=excluded.owner,allowed_kinds=excluded.allowed_kinds,paused=excluded.paused,practice_only=excluded.practice_only,
        zendesk_tickets=coalesce($8,a.zendesk_tickets),updated_at=clock_timestamp()
      where not $7 and (a.owner,a.allowed_kinds,a.paused,a.practice_only,a.zendesk_tickets)
        is distinct from (excluded.owner,excluded.allowed_kinds,excluded.paused,excluded.practice_only,coalesce($8,a.zendesk_tickets))
      returning agent_id`, [tenant, input.agentId, input.owner.trim(), [...input.allowedKinds].sort(),
        input.paused, input.practiceOnly ?? true, input.createOnly ?? false, scope]);
    if (input.createOnly && !result.rowCount) {
      throw new TriageError(409, "This agent already exists. Open its permissions to make changes.");
    }
    if (result.rowCount) {
      await invalidate(db, tenant, actor, input.agentId);
      await audit(db, tenant, actor, "agent_updated", input.agentId);
    }
    if (limit !== undefined) {
      const budget = await db.query(`update monolith.business_agents
        set daily_write_limit=$3,updated_at=clock_timestamp()
        where tenant_id=$1 and agent_id=$2 and daily_write_limit is distinct from $3`,
      [tenant, input.agentId, limit]);
      if (budget.rowCount) {
        await audit(db, tenant, actor, "agent_write_budget_updated", `${input.agentId}: ${limit ?? "unlimited"}`);
      }
    }
    return {agentId: input.agentId};
  });
}

async function writeBusinessPolicy(db: PoolClient, tenant: string, actor: string, policy: BusinessPolicy,
  restored?: { revision: number; reason: string }) {
  await db.query(`select set_config('monolith.business_policy_actor',$1,true),
    set_config('monolith.business_policy_source',$2,true),set_config('monolith.business_policy_reason',$3,true)`,
  [actor, restored ? String(restored.revision) : "", restored?.reason ?? ""]);
  const { rows: [record] } = await db.query<{revision: number}>(`insert into monolith.business_policies as p (tenant_id,policy)
    values ($1,$2) on conflict (tenant_id) do update set policy=excluded.policy
    where p.policy is distinct from excluded.policy returning revision`, [tenant, policy]);
  if (record) {
    await invalidate(db, tenant, actor);
    await audit(db, tenant, actor, restored ? "policy_rolled_back" : "policy_updated",
      restored ? JSON.stringify({ revision: record.revision, restored_from: restored.revision, reason: restored.reason }) : JSON.stringify(policy));
  }
  return record?.revision;
}

export function saveBusinessPolicy(tenant: string, actor: string, value: BusinessPolicy, expectedRevision?: number) {
  const policy = parseBusinessPolicy(value);
  return withTenantDb(tenant, async db => {
    await lockConfig(db, tenant, true);
    if (expectedRevision !== undefined && (await policySnapshot(db, tenant)).revision !== expectedRevision) {
      throw new TriageError(409, "active policy changed; reload the policy before saving");
    }
    await writeBusinessPolicy(db, tenant, actor, policy);
    return policy;
  });
}

type PolicyRevision = { revision: number; actor: string; recorded_at: string; restored_from: number | null; reason: string | null };
export function listBusinessPolicyRevisions(tenant: string) {
  return withTenantDb(tenant, async db => {
    await lockConfig(db, tenant);
    const { revision } = await policySnapshot(db, tenant);
    const { rows } = await db.query<PolicyRevision>(`select revision,actor,recorded_at,restored_from,reason
      from monolith.business_policy_revisions where tenant_id=$1 order by revision desc limit 20`, [tenant]);
    return { activeRevision: revision, revisions: rows };
  });
}

async function historicalPolicy(db: PoolClient, tenant: string, revision: number) {
  if (revision === 0) return DEFAULT_BUSINESS_POLICY;
  const { rows: [row] } = await db.query<{policy: unknown}>(
    "select policy from monolith.business_policy_revisions where tenant_id=$1 and revision=$2", [tenant, revision],
  );
  if (!row) throw new TriageError(404, "business policy revision not found");
  return parseBusinessPolicy(row.policy);
}

export function stageBusinessPolicyRollback(tenant: string, actor: string, targetRevision: number, counts: ReadonlyMap<string, number>) {
  return withTenantDb(tenant, async db => {
    await lockConfig(db, tenant);
    const active = await policySnapshot(db, tenant);
    if (targetRevision >= active.revision) throw new TriageError(409, "choose an earlier policy revision");
    const target = await historicalPolicy(db, tenant, targetRevision);
    if (JSON.stringify(target) === JSON.stringify(active.policy)) throw new TriageError(409, "the selected policy already matches the active policy");
    const impact = await rehearseProposalSample(db, tenant, active.policy, target, counts, 30, 25);
    await db.query("delete from monolith.business_policy_rollback_stages where tenant_id=$1 and expires_at<=clock_timestamp()", [tenant]);
    const { rows: [stage] } = await db.query<{id: string; expires_at: string}>(`
      insert into monolith.business_policy_rollback_stages as s (tenant_id,actor,active_revision,target_revision,expires_at)
      values ($1,$2,$3,$4,clock_timestamp()+interval '15 minutes')
      on conflict (tenant_id,actor) do update set id=excluded.id,active_revision=excluded.active_revision,
        target_revision=excluded.target_revision,expires_at=excluded.expires_at returning id,expires_at`,
    [tenant, actor, active.revision, targetRevision]);
    return { stageId: stage.id, expiresAt: stage.expires_at, activeRevision: active.revision, targetRevision,
      activePolicy: active.policy, targetPolicy: target, impact };
  });
}

export function restoreBusinessPolicy(tenant: string, actor: string, stageId: string, reason: string) {
  return withTenantDb(tenant, async db => {
    await lockConfig(db, tenant, true);
    const { rows: [stage] } = await db.query<{active_revision: number; target_revision: number}>(
      `select active_revision,target_revision from monolith.business_policy_rollback_stages
        where tenant_id=$1 and actor=$2 and id=$3 and expires_at>clock_timestamp()`, [tenant, actor, stageId],
    );
    if (!stage) throw new TriageError(409, "rollback preview expired, was replaced, or was already used");
    const active = await policySnapshot(db, tenant);
    if (active.revision !== stage.active_revision) throw new TriageError(409, "active policy changed; preview the rollback again");
    const target = await historicalPolicy(db, tenant, stage.target_revision);
    const revision = await writeBusinessPolicy(db, tenant, actor, target, { revision: stage.target_revision, reason });
    if (revision === undefined) throw new TriageError(409, "the selected policy already matches the active policy");
    await db.query("delete from monolith.business_policy_rollback_stages where tenant_id=$1 and actor=$2 and id=$3",
      [tenant, actor, stageId]);
    return { policy: target, revision, restoredFrom: stage.target_revision };
  });
}

export function pauseBusinessAgent(tenant: string, actor: string, agent: unknown) {
  if (typeof agent !== "string" || !ID.test(agent)) throw new TriageError(422, "invalid agent ID");
  return withTenantDb(tenant, async db => {
    await lockConfig(db, tenant, true);
    const {rows: [settings]} = await db.query<{paused: boolean}>(`select paused from monolith.business_agents
      where tenant_id=$1 and agent_id=$2`, [tenant, agent]);
    if (!settings) throw new TriageError(404, "agent not found");
    if (!settings.paused) {
      await db.query(`update monolith.business_agents set paused=true, updated_at=clock_timestamp()
        where tenant_id=$1 and agent_id=$2`, [tenant, agent]);
      await invalidate(db, tenant, actor, agent);
      await audit(db, tenant, actor, "agent_paused", agent);
    }
    return { agent, paused: true };
  });
}

type ZendeskTarget = NonNullable<ReturnType<typeof zendeskTarget>>;

async function findBusinessAgent(db: PoolClient, tenant: string, agent: string) {
  const {rows: [settings]} = await db.query<BusinessAgent>(`select * from monolith.business_agents
    where tenant_id=$1 and agent_id=$2`, [tenant, agent]);
  return settings;
}

function agentBlockReason(tenant: string, settings: BusinessAgent | undefined,
  operation: "read" | "practice" | "propose" | "approve", target: ZendeskTarget | null, kind?: BusinessActionKind,
  zendeskRecipient = false) {
  if (!settings || settings.paused) return "Agent is paused or unregistered.";
  if (settings.practice_only && (operation === "propose" || operation === "approve")) return "Agent is in practice-only mode.";
  if (kind && !settings.allowed_kinds.includes(kind)) return "Action kind is outside the agent's permissions.";
  const zendesk = usesZendeskConnector(tenant);
  if (zendesk || target || settings.zendesk_tickets.length || zendeskRecipient) {
    if (!zendesk || !target) return "A Zendesk agent can access individual Zendesk tickets only.";
    if (!settings.zendesk_tickets.includes(target.recipient)) return "Ticket is outside the agent's Zendesk permissions.";
  }
  return null;
}

async function scopedZendeskTicket(tenant: string, target: ZendeskTarget, read: boolean) {
  try {
    return { ticket: await zendeskWorkloadTicket(target, tenant, read), reason: null };
  } catch (error) {
    if (!(error instanceof TriageError) || error.status !== 422) throw error;
    return { ticket: null, reason: "Ticket is outside the connector's Zendesk permissions." };
  }
}

export function previewZendeskAccess(tenant: string, agent: unknown, recipient: unknown) {
  const target = zendeskTarget(recipient);
  if (typeof agent !== "string" || !ID.test(agent) || !target) {
    throw new TriageError(422, "provide an agent ID and a Zendesk ticket target such as zendesk:sandbox:42");
  }
  return withTenantDb(tenant, async db => {
    await lockConfig(db, tenant);
    const settings = await findBusinessAgent(db, tenant, agent);
    if (!settings) throw new TriageError(404, "agent not found");
    const read = agentBlockReason(tenant, settings, "read", target);
    const propose = agentBlockReason(tenant, settings, "propose", target, "customer_reply");
    const ifLive = settings.practice_only && !settings.paused
      ? agentBlockReason(tenant, {...settings, practice_only: false}, "propose", target, "customer_reply")
      : undefined;
    const connector = read === null || propose === null || ifLive === null
      ? (await scopedZendeskTicket(tenant, target, false)).reason : null;
    const outcome = (reason: string | null) => ({ allowed: (reason ?? connector) === null, reason: reason ?? connector });
    return { read: outcome(read), propose: outcome(propose), ifLive: ifLive === undefined ? undefined : outcome(ifLive) };
  });
}

async function authorizeBusinessWorkload<T>(workload: Workload, operation: "read" | "practice" | "propose",
  target: ZendeskTarget | null, action: BusinessAction | undefined,
  run: (db: PoolClient, ticket: Awaited<ReturnType<typeof zendeskWorkloadTicket>> | null) => Promise<T>) {
  const {tenant, agent, session} = workload;
  const result = await withTenantDb(tenant, async db => {
    await lockConfig(db, tenant);
    await lockSession(db, tenant, agent, session);
    let reason = await sessionRevokedIn(db, tenant, agent, session) ? "Workload session is revoked." :
      agentBlockReason(tenant, await findBusinessAgent(db, tenant, agent), operation, target, action?.kind,
        action?.kind === "customer_reply" && action.recipient.startsWith("zendesk:"));
    let ticket = null;
    if (!reason && target) {
      ({ ticket, reason } = await scopedZendeskTicket(tenant, target, operation === "read"));
    }
    if (reason) {
      await audit(db, tenant, agent, "agent_access_blocked", `${operation.toUpperCase()} · ${reason}`);
      return { reason };
    }
    return { value: await run(db, ticket) };
  });
  if (result.reason) throw new TriageError(403, result.reason);
  return result.value!;
}

export function readZendeskForWorkload(workload: Workload, recipient: unknown) {
  const target = zendeskTarget(recipient);
  if (!target) throw new TriageError(422, "provide a Zendesk ticket target such as zendesk:sandbox:42");
  return authorizeBusinessWorkload(workload, "read", target, undefined, async (db, ticket) => {
    await audit(db, workload.tenant, workload.agent, "zendesk_ticket_read", "Read an allowed Zendesk ticket.");
    return ticket;
  });
}

export type BusinessProposal = {requestId: string; caseId: string; templateId: BusinessTemplateId; action: BusinessAction};
export function proposeBusinessAction(workload: Workload, input: BusinessProposal) {
  if (!UUID.test(input.requestId) || typeof input.caseId !== "string" || !ID.test(input.caseId)) {
    throw new TriageError(422, "a request UUID and valid case identifier are required");
  }
  const action = parseBusinessAction(input.action);
  const template = validateTemplateAction(input.templateId, action);
  const {tenant, agent, session} = workload;
  const digest = createHash("sha256").update(JSON.stringify([tenant,agent,session,input.requestId.toLowerCase(),
    input.caseId,template,action])).digest("hex");
  return authorizeBusinessWorkload(workload, "propose", zendeskActionTarget(action), action, async db => {
    const existing = await db.query<BusinessDecision>(`select * from monolith.business_decisions
      where tenant_id=$1 and agent_id=$2 and session_id=$3 and request_id=$4`, [tenant, agent, session, input.requestId]);
    if (existing.rows[0]) {
      if (existing.rows[0].digest !== digest) throw new TriageError(409, "request ID already belongs to another proposal");
      return existing.rows[0];
    }
    await db.query(`insert into monolith.business_cases (tenant_id,case_id,template_id)
      values ($1,$2,$3) on conflict do nothing`, [tenant, input.caseId, template]);
    const found = await db.query("select template_id from monolith.business_cases where tenant_id=$1 and case_id=$2", [tenant,input.caseId]);
    if (found.rows[0].template_id !== template) throw new TriageError(409, "case belongs to another workflow");
    if (action.kind === "customer_reply" && action.afterRefundId) {
      const dependency = await db.query(`select 1 from monolith.business_decisions where tenant_id=$1 and id=$2
        and case_id=$3 and action->>'kind'='refund' and status='succeeded'`,
        [tenant,action.afterRefundId,input.caseId]);
      if (!dependency.rowCount) throw new TriageError(409, "customer reply requires a confirmed refund in this case");
    }
    const rule = evaluateBusinessAction(action, await currentPolicy(db, tenant));
    const result = await db.query<BusinessDecision>(`insert into monolith.business_decisions
      (tenant_id,agent_id,session_id,request_id,case_id,template_id,action,digest,reviewer_team,reason)
      values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) returning *`,
      [tenant,agent,session,input.requestId,input.caseId,template,action,digest,rule.reviewerTeam,rule.reason]);
    await audit(db, tenant, agent, "proposed", rule.reason, result.rows[0].id);
    return result.rows[0];
  });
}

export function readBusinessPolicy(tenant: string) {
  return withTenantDb(tenant, db => currentPolicy(db, tenant));
}

async function rehearseProposalSample(db: PoolClient, tenant: string, current: BusinessPolicy, draft: BusinessPolicy,
  reviewerCounts: ReadonlyMap<string, number>, days: number, limit: number): Promise<HistoricalRehearsal> {
  const { rows } = await db.query<HistoricalProposal>(
    `select id, case_id, agent_id, template_id, action, created_at
      from monolith.business_decisions
      where tenant_id=$1 and created_at between statement_timestamp()-make_interval(days=>$2) and statement_timestamp()
      order by created_at desc,id desc limit $3`, [tenant, days, limit],
  );
  return { ...rehearseBusinessHistory(rows, current, draft, reviewerCounts), days, limit };
}

export function historicalBusinessRehearsal(tenant: string, draft: BusinessPolicy, reviewerCounts: ReadonlyMap<string, number>,
  days: number, limit: number): Promise<HistoricalRehearsal> {
  if (!Number.isInteger(days) || days < 1 || days > 90 || !Number.isInteger(limit) || limit < 1 || limit > 50) {
    throw new TriageError(422, "history requires up to 90 days and up to 50 proposals");
  }
  return withTenantDb(tenant, async db => {
    await lockConfig(db, tenant);
    const current = await currentPolicy(db, tenant);
    return rehearseProposalSample(db, tenant, current, draft, reviewerCounts, days, limit);
  });
}

export function practiceBusinessAction(workload: Workload, input: {templateId: BusinessTemplateId; action: BusinessAction}) {
  const action = parseBusinessAction(input.action);
  validateTemplateAction(input.templateId, action);
  return authorizeBusinessWorkload(workload, "practice", zendeskActionTarget(action), action, async db => {
    return {ok:true, ...evaluateBusinessAction(action, await currentPolicy(db, workload.tenant))};
  });
}

type Review = {
  id: string; digest: string; decision: "approve" | "deny" | "request_changes" | "confirm" | "not_applied"; note?: string;
  providerReference?: string;
  approvalStage?: "first" | "final";
};
export type DispatchOutcome = {status: "succeeded" | "failed" | "uncertain"; reference?: string};

function requireReviewTarget(row: BusinessDecision | undefined, teams: string[], digest: string): asserts row is BusinessDecision {
  if (!row) throw new TriageError(404, "decision not found");
  if (!teams.includes(row.reviewer_team)) throw new TriageError(403, "reviewer team does not match the policy");
  if (row.digest !== digest) throw new TriageError(409, "proposal does not match the review");
}

function requireUncertain(row: BusinessDecision & { stranded: boolean }) {
  if (row.status !== "uncertain" && !(row.status === "dispatching" && row.stranded)) {
    throw new TriageError(409, "only an uncertain or interrupted action may be reconciled");
  }
}

export function businessRecoveryAction(tenant: string, teams: string[], id: string, digest: string) {
  return withTenantDb(tenant, async db => {
    const { rows } = await db.query<BusinessDecision & { stranded: boolean }>(`select *,
      reviewed_at<clock_timestamp()-interval '1 minute' as stranded
      from monolith.business_decisions where tenant_id=$1 and id=$2`, [tenant,id]);
    const row = rows[0];
    requireReviewTarget(row, teams, digest);
    requireUncertain(row);
    return row.action;
  });
}

export function escalateBusinessDeadline(tenant: string, actor: string, teams: string[], admin: boolean,
  input: { id: string; digest: string; note: string }) {
  return withTenantDb(tenant, async db => {
    await lockConfig(db, tenant);
    const { rows: [scope] } = await db.query<{agent_id: string; session_id: string}>(
      "select agent_id,session_id from monolith.business_decisions where tenant_id=$1 and id=$2", [tenant, input.id],
    );
    if (!scope) throw new TriageError(404, "decision not found");
    await lockSession(db, tenant, scope.agent_id, scope.session_id);
    const { rows: [row] } = await db.query<BusinessDecision>(
      "select * from monolith.business_decisions where tenant_id=$1 and id=$2 for update", [tenant, input.id],
    );
    if (!row) throw new TriageError(404, "decision not found");
    if (!admin && !teams.includes(row.reviewer_team)) throw new TriageError(403, "reviewer team does not match the policy");
    if (row.digest !== input.digest) throw new TriageError(409, "proposal does not match the escalation");
    if (row.status !== "pending") throw new TriageError(409, "proposal is no longer pending");
    if (await sessionRevokedIn(db, tenant, row.agent_id, row.session_id)) throw new TriageError(403, "workload session is revoked");
    if (row.escalated_at) throw new TriageError(409, "proposal is already escalated");
    const { rows: [updated] } = await db.query<BusinessDecision>(`with decision_time as (select clock_timestamp() as at)
      update monolith.business_decisions d set escalated_at=t.at,escalated_by=$3
      from decision_time t where d.tenant_id=$1 and d.id=$2 and d.expires_at>t.at returning d.*`,
    [tenant, input.id, actor]);
    if (!updated) throw new TriageError(409, "the approval deadline has passed");
    await audit(db, tenant, actor, "deadline_escalated", input.note, input.id);
    return updated;
  });
}

export async function reviewBusinessAction(tenant: string, actor: string, teams: string[], input: Review,
  dispatch: (id: string, action: BusinessAction) => Promise<DispatchOutcome>) {
  const reconcile = input.decision === "confirm" || input.decision === "not_applied";
  if (!UUID.test(input.id) || !/^[0-9a-f]{64}$/.test(input.digest) ||
      !["approve","deny","request_changes","confirm","not_applied"].includes(input.decision) ||
      (input.approvalStage !== undefined && (input.decision !== "approve" ||
        !["first","final"].includes(input.approvalStage))) ||
      (input.note !== undefined && (typeof input.note !== "string" || input.note.length > 1000 || input.note.includes("\0"))) ||
      ((reconcile || input.decision === "request_changes") && !input.note?.trim())) {
    throw new TriageError(422, "invalid review or missing review note");
  }
  const claimed = await withTenantDb(tenant, async db => {
    await lockConfig(db, tenant);
    if (input.decision === "approve") {
      const { rows: [scope] } = await db.query<{agent_id: string; session_id: string}>(
        "select agent_id,session_id from monolith.business_decisions where tenant_id=$1 and id=$2",
        [tenant,input.id],
      );
      if (scope) await lockSession(db, tenant, scope.agent_id, scope.session_id);
    }
    const {rows} = await db.query<BusinessDecision & {expired: boolean; stranded: boolean}>(`select *,
      expires_at<=clock_timestamp() as expired, reviewed_at<clock_timestamp()-interval '1 minute' as stranded
      from monolith.business_decisions where tenant_id=$1 and id=$2 for update`, [tenant,input.id]);
    const row = rows[0];
    requireReviewTarget(row, teams, input.digest);
    if (reconcile) {
      requireUncertain(row);
      const status = input.decision === "confirm" ? "succeeded" : "failed";
      const result = await db.query<BusinessDecision>(`update monolith.business_decisions set status=$3,reference=coalesce($4, reference)
        where tenant_id=$1 and id=$2 returning *`, [tenant,input.id,status,input.providerReference ?? null]);
      await audit(db, tenant, actor, `reconciled_${status}`, input.note!.trim(), input.id);
      return result.rows[0];
    }
    if (row.status !== "pending") throw new TriageError(409, "proposal is no longer pending");
    const dual = input.decision === "approve" && row.required_approvals === 2;
    if (!dual && input.approvalStage !== undefined) throw new TriageError(409, "this proposal uses single approval");
    const revoked = input.decision === "approve" && await sessionRevokedIn(db, tenant, row.agent_id, row.session_id);
    let expired = row.expired;
    if (dual && !revoked && !expired) {
      if (row.first_approved_by === actor) throw new TriageError(409, "a different reviewer must record the second approval");
      const expectedStage = row.first_approved_by ? "final" : "first";
      if (input.approvalStage !== expectedStage) throw new TriageError(409, "approval stage changed; reload the decision");
      if (!row.first_approved_by) {
        const { rows: [first] } = await db.query<BusinessDecision>(`with decision_time as (select clock_timestamp() as at)
          update monolith.business_decisions d set first_approved_by=$3,first_approved_at=t.at
          from decision_time t where d.tenant_id=$1 and d.id=$2 and d.expires_at>t.at returning d.*`,
        [tenant,input.id,actor]);
        if (first) {
          await audit(db, tenant, actor, "first_approval_recorded", input.note?.trim() || "", input.id);
          return first;
        }
        expired = true;
      }
    }
    const status = revoked ? "revoked" : expired ? "expired" : input.decision === "approve" ? "dispatching" :
      input.decision === "deny" ? "denied" : "changes_requested";
    // The partial unique index also serializes two different refund proposals for the same case.
    const result = await db.query<BusinessDecision>(`update monolith.business_decisions
      set status=$3,reviewer=$4,reviewed_at=clock_timestamp() where tenant_id=$1 and id=$2 returning *`,
      [tenant,input.id,status,actor]);
    await audit(db, tenant, actor, status, input.note?.trim() || "", input.id);
    return result.rows[0];
  }).catch((error: unknown) => {
    if (typeof error === "object" && error !== null && "constraint" in error) {
      if (error.constraint === "business_case_one_refund") {
        throw new TriageError(409, "a refund has already been dispatched for this case");
      }
      if (error.constraint === "business_agent_daily_write_limit") {
        throw new TriageError(429, "This agent has reached its daily write budget. The proposal remains pending until it expires or capacity is available.");
      }
    }
    throw error;
  });
  if (claimed.status !== "dispatching") return claimed;

  // Consumption is durable before starting I/O. A crash after the provider
  // receives the action leaves a reconcilable record that cannot be replayed.
  return withTenantDb(tenant, async db => {
    await lockConfig(db, tenant);
    await lockSession(db, tenant, claimed.agent_id, claimed.session_id);
    const {rows} = await db.query<BusinessDecision & {expired: boolean}>(`select *,expires_at<=clock_timestamp() as expired
      from monolith.business_decisions where tenant_id=$1 and id=$2 for update`, [tenant,input.id]);
    const row = rows[0];
    if (row.status !== "dispatching") return row;
    let status: Status;
    let reference: string | null = null;
    let reason: string | null = null;
    if (await sessionRevokedIn(db, tenant, row.agent_id, row.session_id)) status = "revoked";
    else if ((reason = agentBlockReason(tenant, await findBusinessAgent(db, tenant, row.agent_id), "approve", zendeskActionTarget(row.action),
      row.action.kind, row.action.kind === "customer_reply" && row.action.recipient.startsWith("zendesk:")))) status = "stale";
    else if (row.expired) status = "expired";
    else {
      try {
        const outcome = await dispatch(row.id, row.action);
        status = outcome.status;
        reference = outcome.reference ?? null;
      } catch {
        status = "uncertain";
      }
    }
    const result = await db.query<BusinessDecision>(`update monolith.business_decisions set status=$3,reference=$4
      where tenant_id=$1 and id=$2 returning *`, [tenant,row.id,status,reference]);
    await audit(db, tenant, actor, status, reason ?? reference ?? "", row.id);
    return result.rows[0];
  });
}

export type BusinessCase = {
  case_id: string; template_id: BusinessTemplateId; assignee: string | null;
  pending: number; pending_teams: string[]; uncertain: number; can_claim: boolean; recipient: string | null;
};

type CaseEvidenceRows = Pick<BusinessCase, "case_id" | "template_id" | "assignee"> & {
  decisions: Array<Omit<BusinessDecision, "action" | "reason"> & { kind: BusinessActionKind; recorded_status: Status }>;
  activity: Array<Omit<Activity, "note">>;
};

export function readCaseEvidence(tenant: string, caseId: string) {
  if (!ID.test(caseId)) throw new TriageError(422, "invalid case identifier");
  return withTenantDb(tenant, async (db) => {
    const { rows: [row] } = await db.query<CaseEvidenceRows>(`select c.case_id, c.template_id, c.assignee,
        (select coalesce(jsonb_agg(to_jsonb(decision) order by decision.created_at desc, decision.id desc), '[]')
           from (select id, case_id, template_id, agent_id, session_id, action->>'kind' as kind,
                         digest, reviewer_team, status as recorded_status, ${EFFECTIVE_STATUS} as status,
                         reviewer, reference, created_at, expires_at, reviewed_at, escalated_at, escalated_by,
                         required_approvals, first_approved_by, first_approved_at
                    from monolith.business_decisions
                   where tenant_id=c.tenant_id and case_id=c.case_id
                   order by created_at desc,id desc limit $3) decision) as decisions,
        (select coalesce(jsonb_agg(to_jsonb(entry) order by entry.created_at desc, entry.id desc), '[]')
           from (select a.id, a.decision_id, a.actor, a.event, a.created_at, a.handoff_from, a.handoff_to
                    from monolith.business_activity a join monolith.business_decisions d
                      on d.tenant_id=a.tenant_id and d.id=a.decision_id
                   where d.tenant_id=c.tenant_id and d.case_id=c.case_id
                   order by a.created_at desc,a.id desc limit $3) entry) as activity
      from monolith.business_cases c where c.tenant_id=$1 and c.case_id=$2`,
    [tenant, caseId, CASE_EVIDENCE_LIMIT + 1]);
    if (!row) throw new TriageError(404, "case not found");
    const { decisions, activity, ...businessCase } = row;
    return {
      case: { tenant_id: tenant, ...businessCase },
      decisions: decisions.slice(0, CASE_EVIDENCE_LIMIT),
      activity: activity.slice(0, CASE_EVIDENCE_LIMIT),
      truncated: { decisions: decisions.length > CASE_EVIDENCE_LIMIT, activity: activity.length > CASE_EVIDENCE_LIMIT },
    };
  });
}

const caseFilters = ["all", "unassigned", "mine", "needs_review", "my_review", "uncertain"];

export function businessCases(tenant: string, actor: string, teams: string[], filter: string, search: string, after?: string) {
  if (!caseFilters.includes(filter) || search.length > 128 || search.includes("\0") || (after !== undefined && !ID.test(after))) {
    throw new TriageError(422, "invalid case filter or cursor");
  }
  return withTenantDb(tenant, async db => {
    const { rows } = await db.query<BusinessCase>(`select c.case_id,c.template_id,c.assignee,
        counts.pending,counts.pending_teams,counts.uncertain,counts.can_claim,latest.recipient
      from monolith.business_cases c
      cross join lateral (
        select count(*) filter(where status='pending' and expires_at>now())::integer as pending,
          coalesce(array_agg(distinct reviewer_team order by reviewer_team)
            filter(where status='pending' and expires_at>now()),'{}'::text[]) as pending_teams,
          count(*) filter(where status='uncertain' or
            (status='dispatching' and reviewed_at<now()-interval '1 minute'))::integer as uncertain,
          coalesce(bool_or(reviewer_team=any($3::text[])),false) as can_claim
        from monolith.business_decisions d where d.tenant_id=c.tenant_id and d.case_id=c.case_id
      ) counts
      left join lateral (
        select action->>'recipient' as recipient from monolith.business_decisions d
        where d.tenant_id=c.tenant_id and d.case_id=c.case_id
        order by created_at desc,id desc limit 1
      ) latest on true
      where c.tenant_id=$1 and ($6::text is null or c.case_id>$6)
        and ($5='' or strpos(lower(c.case_id),lower($5))>0 or strpos(lower(latest.recipient),lower($5))>0)
        and case $4 when 'all' then true when 'unassigned' then c.assignee is null
          when 'mine' then c.assignee=$2 when 'needs_review' then counts.pending>0
          when 'my_review' then counts.pending_teams && $3::text[]
          when 'uncertain' then counts.uncertain>0 end
      order by c.case_id limit 26`, [tenant,actor,teams,filter,search,after ?? null]);
    return { cases: rows.slice(0, 25), next: rows.length > 25 ? rows[24].case_id : null };
  });
}

type CaseAssignment = { operation: "claim" | "release" } |
  { operation: "transfer"; recipient: string; expectedAssignee: string };

function transferableAssignee(assignee: string | null, actor: string, admin: boolean): string {
  if (!assignee) throw new TriageError(409, "claim the case before transferring it");
  if (assignee !== actor && !admin) throw new TriageError(403, "only the owner or an admin can transfer this case");
  return assignee;
}

export function businessCaseTransferOptions(tenant: string, actor: string, admin: boolean, caseId: string) {
  if (!ID.test(caseId)) throw new TriageError(422, "invalid case identifier");
  return withTenantDb(tenant, async db => {
    const { rows: [row] } = await db.query<{ assignee: string | null; teams: string[] }>(
      `select assignee, array(select distinct d.reviewer_team from monolith.business_decisions d
        where d.tenant_id=c.tenant_id and d.case_id=c.case_id) as teams
        from monolith.business_cases c where tenant_id=$1 and case_id=$2`, [tenant, caseId],
    );
    if (!row) throw new TriageError(404, "case not found");
    const assignee = transferableAssignee(row.assignee, actor, admin);
    const teams = new Set(row.teams);
    const recipients = [...businessAssignmentRoster(tenant)]
      .filter(([name, memberships]) => name !== assignee && memberships.some(team => teams.has(team)))
      .map(([name]) => name).sort();
    return { assignee, recipients };
  });
}

export function assignBusinessCase(tenant: string, actor: string, teams: string[], admin: boolean,
  caseId: string, assignment: CaseAssignment) {
  if (!ID.test(caseId)) throw new TriageError(422, "invalid case identifier");
  const { operation } = assignment;
  return withTenantDb(tenant, async db => {
    const { rows: [row] } = await db.query<{assignee: string | null}>(`select assignee
      from monolith.business_cases where tenant_id=$1 and case_id=$2 for update`, [tenant,caseId]);
    if (!row) throw new TriageError(404, "case not found");
    if (operation === "claim" && row.assignee && row.assignee !== actor) {
      throw new TriageError(409, "another reviewer already owns this case");
    }
    if (operation === "release" && row.assignee !== actor && !admin) {
      throw new TriageError(403, "only the owner or an admin can release this case");
    }
    let handoff: { from: string; to: string } | null = null;
    let requiredTeams = teams;
    if (assignment.operation === "transfer") {
      const from = transferableAssignee(row.assignee, actor, admin);
      if (from !== assignment.expectedAssignee) throw new TriageError(409, "case assignment changed; reload the case");
      if (from === assignment.recipient) throw new TriageError(422, "choose a different reviewer");
      requiredTeams = businessAssignmentRoster(tenant).get(assignment.recipient) ?? [];
      handoff = { from, to: assignment.recipient };
    }
    const { rows: [decision] } = await db.query<{id: string}>(`select id from monolith.business_decisions
      where tenant_id=$1 and case_id=$2 and (not $3 or reviewer_team=any($4::text[]))
      order by created_at desc,id desc limit 1`, [tenant,caseId,operation !== "release",requiredTeams]);
    if (!decision) throw new TriageError(403, "case reviewer team membership is required");
    const assignee = handoff ? handoff.to : operation === "claim" ? actor : null;
    if (assignee !== row.assignee) {
      await db.query("update monolith.business_cases set assignee=$3 where tenant_id=$1 and case_id=$2",
        [tenant,caseId,assignee]);
      if (handoff) {
        await db.query(`insert into monolith.business_activity
          (tenant_id,decision_id,actor,event,note,handoff_from,handoff_to)
          values ($1,$2,$3,'case_transferred',$4,$5,$6)`,
        [tenant,decision.id,actor,`Case transferred from ${handoff.from} to ${handoff.to}.`,handoff.from,handoff.to]);
      } else {
        await audit(db, tenant, actor, operation === "claim" ? "case_claimed" : "case_released",
          operation === "claim" ? caseId : `${caseId} released from ${row.assignee}`, decision.id);
      }
    }
    return { caseId, assignee };
  });
}

type WorkspacePage = {before?: string; activityBefore?: string; status?: string; id?: string; caseId?: string; search?: string};
type HistoryView = "decisions" | "activity" | "case";

function validateWorkspacePage(page: WorkspacePage) {
  if ([page.before,page.activityBefore,page.id].some(value => value !== undefined && !UUID.test(value)) ||
      (page.caseId !== undefined && !ID.test(page.caseId)) ||
      (page.status !== undefined && !["pending","dispatching","denied","changes_requested","succeeded","failed",
        "uncertain","expired","stale","revoked","needs_review","due_soon","escalated"].includes(page.status)) ||
      (page.search !== undefined && (page.search.length > 128 || [...page.search].some(char => {
        const code = char.charCodeAt(0);
        return code < 32 || code === 127;
      })))) {
    throw new TriageError(422, "invalid decision filter or cursor");
  }
}

async function readDecisionPage(db: PoolClient, tenant: string, page: WorkspacePage) {
  const result = await db.query<BusinessDecision & {effective_status: Status; due_soon: boolean}>(`select d.*,s.effective_status,
      ${DUE_SOON} as due_soon
    from monolith.business_decisions d cross join lateral (select ${EFFECTIVE_STATUS} as effective_status) s
    where d.tenant_id=$1 and ($2::uuid is null or (d.created_at,d.id)<(
      select created_at,id from monolith.business_decisions where tenant_id=$1 and id=$2))
      and case $3::text when 'due_soon' then ${DUE_SOON}
        when 'escalated' then ${OPEN_ESCALATION}
        when 'needs_review' then effective_status in ('pending','uncertain')
        else ($3 is null or effective_status=$3) end
      and ($4::uuid is null or d.id=$4)
      and ($5::text is null or d.case_id=$5)
      and ($6::text is null or strpos(lower(concat_ws(chr(10),
        d.id::text,d.case_id,d.agent_id,d.reviewer_team,d.reference)), lower($6))>0)
    order by d.created_at desc,d.id desc limit 51`,
  [tenant, page.before ?? null, page.status ?? null, page.id ?? null, page.caseId ?? null, page.search?.trim() || null]);
  return {
    decisions: result.rows.slice(0,50).map(row => ({...row,status:row.effective_status})),
    next: result.rows.length > 50 ? result.rows[49].id : null,
  };
}

async function readActivityPage(db: PoolClient, tenant: string, page: WorkspacePage) {
  const result = await db.query<Activity>(`select * from monolith.business_activity a where tenant_id=$1
    and ($2::uuid is null or (a.created_at,a.id)<(
      select created_at,id from monolith.business_activity where tenant_id=$1 and id=$2))
    and ($3::text is null or exists (
      select 1 from monolith.business_decisions d
      where d.tenant_id=a.tenant_id and d.id=a.decision_id and d.case_id=$3))
    order by created_at desc,id desc limit 101`, [tenant, page.activityBefore ?? null, page.caseId ?? null]);
  return {
    activity: result.rows.slice(0,100),
    activityNext: result.rows.length > 100 ? result.rows[99].id : null,
  };
}

export function businessHistory(tenant: string, page: WorkspacePage, view: HistoryView) {
  validateWorkspacePage(page);
  if (view === "case" && !page.caseId) throw new TriageError(422, "a case ID is required");
  return withTenantDb(tenant, async db => {
    if (view === "activity") return readActivityPage(db, tenant, page);
    const decisions = await readDecisionPage(db, tenant, page);
    if (view === "decisions") return decisions;
    return { ...decisions, ...await readActivityPage(db, tenant, page) };
  });
}

export function businessWorkspace(tenant: string, page: WorkspacePage = {}) {
  validateWorkspacePage(page);
  return withTenantDb(tenant, async db => {
    const agents = await db.query<BusinessAgent>(`select a.*,coalesce(u.reserved,0) as writes_reserved_today,
      (select max(d.created_at) from monolith.business_decisions d
      where d.tenant_id=a.tenant_id and d.agent_id=a.agent_id) as last_activity
      from monolith.business_agents a left join monolith.business_agent_write_usage u
        on u.tenant_id=a.tenant_id and u.agent_id=a.agent_id
        and u.budget_day=(statement_timestamp() at time zone 'UTC')::date
      where a.tenant_id=$1 order by a.agent_id`, [tenant]);
    const { policy, revision: policyRevision } = await policySnapshot(db, tenant);
    const decisions = await readDecisionPage(db, tenant, page);
    const activity = await readActivityPage(db, tenant, page);
    const report = await db.query<Report>(`select
      count(*) filter(where status='pending' and expires_at>now())::integer as pending,
      count(*) filter(where ${DUE_SOON})::integer as due_soon,
      count(*) filter(where ${OPEN_ESCALATION})::integer as escalated,
      count(*) filter(where status='expired' or (status='pending' and expires_at<=now()))::integer as overdue,
      count(*) filter(where status='denied')::integer as denied,
      count(*) filter(where status='changes_requested')::integer as changes_requested,
      count(*) filter(where status='uncertain' or (status='dispatching' and reviewed_at<now()-interval '1 minute'))::integer as uncertain,
      count(*) filter(where status='succeeded')::integer as succeeded,
      avg(extract(epoch from reviewed_at-created_at))::float8 as mean_review_seconds
      from monolith.business_decisions d where tenant_id=$1`, [tenant]);
    return {agents: agents.rows, policy, policyRevision, ...decisions, ...activity, report: report.rows[0]};
  });
}

export type BusinessWorkspace = Awaited<ReturnType<typeof businessWorkspace>>;

const RECENT_REVIEW = `d.reviewed_at>=now()-interval '7 days'`;
const REPORT_FILTERS = {
  backlog: OPEN_DEADLINE,
  turnaround: `(${RECENT_REVIEW} and d.status not in ('pending','expired','revoked'))`,
  denials: `(${RECENT_REVIEW} and d.status='denied')`,
  receipts: `(d.status='uncertain' or (d.status='dispatching' and d.reviewed_at<now()-interval '1 minute'))`,
};
export type BusinessReportMetric = keyof typeof REPORT_FILTERS | "blocked";
export type BusinessReportEvidence = {
  id: string; case_id: string; agent_id: string; reviewer_team: string; status: Status;
  created_at: string; reviewed_at: string | null;
};
export type BusinessReport = {
  backlog: number; oldest_pending_seconds: number | null; turnaround: number;
  mean_review_seconds: number | null; denials: number; receipts: number; blocked: number | null;
  decisions: BusinessReportEvidence[];
  blocks: Array<{ id: string; actor: string; created_at: string }>;
};

export function businessSupervisorReport(tenant: string, team: string | null, agent: string | null, metric: string | null) {
  if ((team !== null && (!team || team.length > 128 || team.trim() !== team || /\p{Cc}/u.test(team))) ||
      (agent !== null && !ID.test(agent)) ||
      (metric !== null && metric !== "blocked" && !Object.hasOwn(REPORT_FILTERS, metric)) ||
      (metric === "blocked" && team !== null)) {
    throw new TriageError(422, "invalid supervisor report filter");
  }
  return withTenantDb(tenant, async (db): Promise<BusinessReport> => {
    const scope = `d.tenant_id=$1 and ($2::text is null or d.reviewer_team=$2)
      and ($3::text is null or d.agent_id=$3)`;
    const values = [tenant, team, agent];
    const { rows: [summary] } = await db.query<Omit<BusinessReport, "blocked" | "decisions" | "blocks">>(`select
        count(*) filter (where ${REPORT_FILTERS.backlog})::integer as backlog,
        extract(epoch from (now()-min(d.created_at) filter (where ${REPORT_FILTERS.backlog})))::float8 as oldest_pending_seconds,
        count(*) filter (where ${REPORT_FILTERS.turnaround})::integer as turnaround,
        avg(extract(epoch from d.reviewed_at-d.created_at)) filter (where ${REPORT_FILTERS.turnaround})::float8 as mean_review_seconds,
        count(*) filter (where ${REPORT_FILTERS.denials})::integer as denials,
        count(*) filter (where ${REPORT_FILTERS.receipts})::integer as receipts
      from monolith.business_decisions d where ${scope}
        and (d.status in ('pending','uncertain','dispatching') or ${RECENT_REVIEW})`, values);
    let decisions: BusinessReportEvidence[] = [];
    if (metric && metric !== "blocked") {
      const filter = REPORT_FILTERS[metric as keyof typeof REPORT_FILTERS];
      const order = metric === "backlog" ? "d.created_at,d.id" : metric === "receipts"
        ? "d.reviewed_at asc nulls last,d.id" : "d.reviewed_at desc,d.id desc";
      ({ rows: decisions } = await db.query<BusinessReportEvidence>(`select d.id,d.case_id,d.agent_id,
        d.reviewer_team,d.created_at,d.reviewed_at,${EFFECTIVE_STATUS} as status
        from monolith.business_decisions d where ${scope} and ${filter}
        order by ${order} limit 15`, values));
    }
    let blocked: number | null = null;
    let blocks: BusinessReport["blocks"] = [];
    if (team === null) {
      const blockedScope = `tenant_id=$1 and event='agent_access_blocked'
        and created_at>=now()-interval '7 days' and ($2::text is null or actor=$2)`;
      const { rows: [count] } = await db.query<{count: number}>(`select count(*)::integer
        from monolith.business_activity where ${blockedScope}`, [tenant, agent]);
      blocked = count.count;
      if (metric === "blocked") {
        ({ rows: blocks } = await db.query<BusinessReport["blocks"][number]>(`select id,actor,created_at
          from monolith.business_activity where ${blockedScope} order by created_at desc,id desc limit 15`, [tenant, agent]));
      }
    }
    return { ...summary, blocked, decisions, blocks };
  });
}
