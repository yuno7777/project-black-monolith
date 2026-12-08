import type { PoolClient } from "pg";
import { withTenantDb } from "@/lib/db";
import { configuredWorkloadInventory, configuredWorkloadSessions, TriageError } from "@/lib/github-triage";
import { lockAgent, lockSession } from "@/lib/incident-store";
import { moduleAdminToken, vectorAnchorUrl } from "@/lib/onboarding-store";

const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export function validIncidentAgent(id: unknown): id is string {
  return typeof id === "string" && ID.test(id);
}

type Pause = {
  id: string; paused_at: string; paused_by: string; reason: string;
  incident_sessions: string[]; resumed_at: string | null; resumed_by: string | null;
  signoff_required: boolean; recovery_note: string | null;
};

type Ownership = { owner: string; owner_revision: number };
type Handoff = {
  pause_id: string; revision: number; from_actor: string; to_actor: string;
  changed_by: string; changed_at: string; reason: string;
};

const currentOwner = `coalesce(h.to_actor,p.paused_by) as owner, coalesce(h.revision,0) as owner_revision`;
const latestHandoff = `left join lateral (
  select to_actor,revision from monolith.agent_incident_handoffs
  where tenant_id=p.tenant_id and agent_id=p.agent_id and pause_id=p.id
  order by revision desc limit 1
) h on true`;

export function assignedAgentIncidents(tenant: string, actor: string) {
  return withTenantDb(tenant, async (db) => {
    const { rows } = await db.query<Pick<Pause, "paused_at"> & { agent_id: string }>(`
      select p.agent_id,p.paused_at from monolith.agent_incident_pauses p ${latestHandoff}
      where p.tenant_id=$1 and p.resumed_at is null and coalesce(h.to_actor,p.paused_by)=$2
      order by p.paused_at desc,p.agent_id limit 26`, [tenant, actor]);
    return { incidents: rows.slice(0, 25), truncated: rows.length > 25 };
  });
}

export function handoffAgentIncident(tenant: string, agent: string, actor: string, change: {
  pauseId: string; revision: number; owner: string; reason: string;
}) {
  return withTenantDb(tenant, async (db) => {
    await lockAgent(db, tenant, agent, true);
    const { rows: [active] } = await db.query<Ownership>(`select ${currentOwner}
      from monolith.agent_incident_pauses p ${latestHandoff}
      where p.tenant_id=$1 and p.agent_id=$2 and p.id=$3 and p.resumed_at is null`,
    [tenant, agent, change.pauseId]);
    if (!active || active.owner_revision !== change.revision) {
      throw new TriageError(409, "The pause or its owner changed. Inspect the agent again before handing it off.");
    }
    if (change.owner === active.owner) throw new TriageError(422, "Choose a different incident owner.");
    const { rows: [handoff] } = await db.query<Handoff>(`insert into monolith.agent_incident_handoffs
      (tenant_id,agent_id,pause_id,revision,from_actor,to_actor,changed_by,reason)
      values ($1,$2,$3,$4,$5,$6,$7,$8) returning pause_id,revision,from_actor,to_actor,changed_by,changed_at,reason`,
    [tenant, agent, change.pauseId, change.revision + 1, active.owner, change.owner, actor, change.reason]);
    return handoff;
  });
}

async function observedSessions(db: PoolClient, tenant: string, agent: string) {
  const { rows } = await db.query<{ session_id: string }>(
    `select session_id from (
      (select session_id from monolith.security_events
        where tenant_id=$1 and agent_id=$2 and session_id is not null
          and received_at >= clock_timestamp() - interval '24 hours'
        order by received_at desc limit 1024)
      union
      select session_id from monolith.github_triage_actions
        where tenant_id=$1 and agent_id=$2 and status in ('pending','dispatching')
      union
      select session_id from monolith.business_decisions
        where tenant_id=$1 and agent_id=$2 and status in ('pending','dispatching')
    ) known limit 512`, [tenant, agent],
  );
  return rows.map((row) => row.session_id).filter(validIncidentAgent);
}

export function pauseAgent(tenant: string, agent: string, actor: string, reason: string) {
  return withTenantDb(tenant, async (db) => {
    await lockAgent(db, tenant, agent, true);
    const { rows: [existing] } = await db.query<Pause>(
      "select * from monolith.agent_incident_pauses where tenant_id=$1 and agent_id=$2 and resumed_at is null",
      [tenant, agent],
    );
    if (existing) return existing;
    const sessions = [...new Set([
      ...configuredWorkloadSessions(tenant, agent), ...await observedSessions(db, tenant, agent),
    ])].sort();
    const { rows: [pause] } = await db.query<Pause>(
      `insert into monolith.agent_incident_pauses (tenant_id,agent_id,paused_by,reason,incident_sessions)
       values ($1,$2,$3,$4,$5::text[]) returning *`, [tenant, agent, actor, reason, sessions],
    );
    await db.query(
      `insert into monolith.revoked_sessions (tenant_id,agent_id,session_id,reason,triggered_by)
       select $1,$2,session_id,$4,$5 from unnest($3::text[]) as affected(session_id)
       on conflict (tenant_id,agent_id,session_id) do update
       set revoked_at=clock_timestamp(), restored_at=null, reason=excluded.reason, triggered_by=excluded.triggered_by
       where monolith.revoked_sessions.restored_at is not null`,
      [tenant, agent, sessions, reason, actor],
    );
    return pause;
  });
}

export function resumeAgent(tenant: string, agent: string, actor: string, signoff?: { pauseId: string; note: string }) {
  return withTenantDb(tenant, async (db) => {
    await lockAgent(db, tenant, agent, true);
    const { rows: [active] } = await db.query<Pick<Pause, "id" | "signoff_required">>(
      "select id,signoff_required from monolith.agent_incident_pauses where tenant_id=$1 and agent_id=$2 and resumed_at is null",
      [tenant, agent],
    );
    if (signoff && active?.id !== signoff.pauseId) {
      throw new TriageError(409, "The agent pause changed. Inspect the agent again before resuming.");
    }
    if (!active) return null;
    if (active.signoff_required && !signoff) {
      throw new TriageError(409, "Review the active pause and provide recovery signoff before resuming.");
    }
    const { rows: [pause] } = await db.query<Pause>(
      `update monolith.agent_incident_pauses set resumed_at=clock_timestamp(),resumed_by=$3,recovery_note=$5
       where tenant_id=$1 and agent_id=$2 and id=$4 and resumed_at is null returning *`,
      [tenant, agent, actor, active.id, signoff?.note ?? null],
    );
    if (signoff && !pause) throw new TriageError(409, "The agent pause changed. Inspect the agent again before resuming.");
    return pause ?? null;
  });
}

type RetiredSession = {
  session_id: string; retired_at: string; retired_by: string; retirement_reason: string;
};

export function retireWorkloadSession(tenant: string, agent: string, session: string, actor: string, reason: string) {
  return withTenantDb(tenant, async (db) => {
    await lockSession(db, tenant, agent, session);
    const { rows: [prior] } = await db.query<RetiredSession>(`select session_id,retired_at,retired_by,retirement_reason
      from monolith.revoked_sessions where tenant_id=$1 and agent_id=$2 and session_id=$3`, [tenant, agent, session]);
    if (prior?.retired_at) return prior;
    if (!prior && !configuredWorkloadSessions(tenant, agent).includes(session)) {
      throw new TriageError(404, "workload session was not found for this tenant and agent");
    }
    const { rows: [retired] } = await db.query<RetiredSession>(`insert into monolith.revoked_sessions
        (tenant_id,agent_id,session_id,reason,triggered_by,retired_at,retired_by,retirement_reason)
      values ($1,$2,$3,$5,$4,clock_timestamp(),$4,$5)
      on conflict (tenant_id,agent_id,session_id) do update set
        revoked_at=case when monolith.revoked_sessions.restored_at is null
          then monolith.revoked_sessions.revoked_at else clock_timestamp() end,
        restored_at=null,retired_at=excluded.retired_at,retired_by=excluded.retired_by,retirement_reason=excluded.retirement_reason
      returning session_id,retired_at,retired_by,retirement_reason`, [tenant, agent, session, actor, reason]);
    return retired;
  });
}

async function sourceScope(tenant: string, agent: string) {
  const url = vectorAnchorUrl("/admin/source-access");
  const token = moduleAdminToken();
  if (!url || !token) return { available: false as const };
  try {
    const response = await fetch(url, {
      headers: { authorization: `Bearer ${token}`, "x-monolith-tenant-id": tenant },
      cache: "no-store", signal: AbortSignal.timeout(3000), redirect: "error",
    });
    if (!response.ok) return { available: false as const };
    const grants: unknown = (await response.json()).grants;
    if (!Array.isArray(grants)) return { available: false as const };
    const sources = grants.flatMap((grant) =>
      grant && grant.agent === agent && typeof grant.source === "string" ? [grant.source as string] : [],
    );
    return { available: true as const, sources: sources.slice(0, 100), truncated: sources.length > 100 };
  } catch {
    return { available: false as const };
  }
}

async function incidentRows(tenant: string, agent: string) {
  return withTenantDb(tenant, async (db) => {
    const params = [tenant, agent];
    const { rows: [incident] } = await db.query<{ pauses: Array<Pause & Ownership>; handoffs: Handoff[] }>(`
      select
        (select coalesce(jsonb_agg(to_jsonb(recent_pauses)
          order by (resumed_at is null) desc,paused_at desc,id),'[]') from (
            select p.*,${currentOwner} from monolith.agent_incident_pauses p ${latestHandoff}
            where p.tenant_id=$1 and p.agent_id=$2 order by (p.resumed_at is null) desc,p.paused_at desc,p.id limit 25
          ) recent_pauses) as pauses,
        (select coalesce(jsonb_agg(to_jsonb(recent_handoffs) order by changed_at desc,pause_id,revision desc),'[]') from (
            select pause_id,revision,from_actor,to_actor,changed_by,reason,changed_at
            from monolith.agent_incident_handoffs where tenant_id=$1 and agent_id=$2
            order by changed_at desc,pause_id,revision desc limit 25
          ) recent_handoffs) as handoffs`, params);
    const pauses = incident.pauses.map((pause) => ({
      ...pause,
      paused_at: new Date(pause.paused_at).toISOString(),
      resumed_at: pause.resumed_at === null ? null : new Date(pause.resumed_at).toISOString(),
    }));
    const paused = pauses.some((pause) => pause.resumed_at === null);
    const revoked = await db.query<{
      session_id: string; revoked_at: string; triggered_by: string;
      retired_at: string | null; retired_by: string | null; retirement_reason: string | null;
    }>(
      `select session_id,revoked_at,triggered_by,retired_at,retired_by,retirement_reason from monolith.revoked_sessions
       where tenant_id=$1 and agent_id=$2 and restored_at is null order by revoked_at desc limit 100`, params);
    const workloadSessions = configuredWorkloadInventory(tenant, agent);
    const configuredRevocations = await db.query<{session_id: string; retired_at: string | null}>(
      `select session_id,retired_at from monolith.revoked_sessions
       where tenant_id=$1 and agent_id=$2 and restored_at is null and session_id=any($3::text[])`,
      [...params, workloadSessions.map((session) => session.session_id)]);
    const knownRevocations = new Map(configuredRevocations.rows.map((row) => [row.session_id, row]));
    const github = await db.query(`select id,session_id,issue,repository,kind,status,reviewer,created_at
      from monolith.github_triage_actions where tenant_id=$1 and agent_id=$2 order by created_at desc limit 50`, params);
    const business = await db.query(`select id,session_id,case_id,action->>'kind' as kind,status,reviewer,created_at
      from monolith.business_decisions where tenant_id=$1 and agent_id=$2 order by created_at desc limit 50`, params);
    const events = await db.query(`select event_id,session_id,module,event_type,outcome,received_at
      from monolith.security_events where tenant_id=$1 and agent_id=$2 order by received_at desc limit 50`, params);
    return {
      paused, pauses, handoffs: incident.handoffs, revoked_sessions: revoked.rows,
      workload_sessions: workloadSessions.map((session) => {
        const revokedSession = knownRevocations.get(session.session_id);
        return { ...session, state: revokedSession?.retired_at ? "retired" :
          revokedSession || paused ? "revoked" :
            session.active_credentials ? "active" : "expired" };
      }),
      github_actions: github.rows,
      business_actions: business.rows, events: events.rows,
    };
  });
}

export async function readAgentIncident(tenant: string, agent: string) {
  const [evidence, source_scope] = await Promise.all([incidentRows(tenant, agent), sourceScope(tenant, agent)]);
  return { tenant_id: tenant, agent_id: agent, exported_at: new Date().toISOString(), ...evidence, source_scope };
}
