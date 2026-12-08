import { withTenantDb } from "@/lib/db";
import { TriageError } from "@/lib/github-triage";

export const reviewStates = ["pending", "uncertain", "all", "succeeded", "denied", "failed", "expired",
  "revoked", "changes_requested", "stale", "dispatching", "reconciled"] as const;
const providers = ["all", "github", "business"];
const identity = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;

export type UnifiedDecision = {
  id: string; provider: "github" | "business"; agent_id: string; title: string; kind: string;
  team: string | null; case_id: string | null; status: string; created_at: string; expires_at: string;
};

export function unifiedReview(tenant: string, query: URLSearchParams) {
  const provider = query.get("provider") ?? "all";
  const status = query.get("status") ?? "pending";
  const agent = query.get("agent");
  const team = query.get("team");
  const caseId = query.get("case");
  const deadline = query.get("deadline") ?? "all";
  const before = query.get("before");
  const [cursorProvider, cursorId, extra] = before?.split(":") ?? [];
  if (!providers.includes(provider) || !reviewStates.some(value => value === status) ||
      !["all", "soon"].includes(deadline) ||
      [agent, team, caseId].some(value => value !== null && !identity.test(value)) ||
      (before !== null && (extra !== undefined || !["github", "business"].includes(cursorProvider) || !uuid.test(cursorId ?? "")))) {
    throw new TriageError(422, "Invalid review filter or page cursor.");
  }

  return withTenantDb(tenant, async db => {
    const scopes = [tenant, provider, status, agent, team, caseId, deadline, cursorProvider ?? null, cursorId ?? null];
    // The index-backed branches each produce at most one page. Keep the
    // database timestamp on the cursor so equal millisecond values do not skip rows.
    const revoked = `(exists(select 1 from monolith.revoked_sessions r
        where (r.tenant_id,r.agent_id,r.session_id)=(d.tenant_id,d.agent_id,d.session_id) and r.restored_at is null)
      or exists(select 1 from monolith.agent_incident_pauses p
        where (p.tenant_id,p.agent_id)=(d.tenant_id,d.agent_id) and p.resumed_at is null))`;
    const base = `d.tenant_id=$1 and ($4::text is null or d.agent_id=$4)
      and ($8::text is null or (d.created_at,q.provider,d.id)<(select created_at,$8,$9::uuid from anchor))
      and case $3::text when 'pending' then d.status='pending' and d.expires_at>statement_timestamp()
        when 'uncertain' then d.status in ('uncertain','dispatching') else true end
      and ($3='all' or q.status=$3)
      and ($7::text='all' or (q.status='pending' and d.expires_at<=statement_timestamp()+interval '5 minutes'))`;
    const effectiveStatus = (github: boolean) => `case
      ${github ? "when d.reconciliation_outcome is not null then 'reconciled'" : ""}
      when d.status='pending' and ${revoked} then 'revoked'
      when d.status='pending' and d.expires_at<=statement_timestamp() then 'expired'
      when d.status='dispatching' and d.reviewed_at<statement_timestamp()-interval '1 minute' then 'uncertain'
      else d.status end`;
    const result = await db.query<UnifiedDecision>(`with anchor as (
      select created_at from monolith.github_triage_actions where tenant_id=$1 and id=$9::uuid and $8='github'
      union all select created_at from monolith.business_decisions where tenant_id=$1 and id=$9::uuid and $8='business'
    ), review as (
      (select d.id,q.provider,d.agent_id,d.repository||' #'||d.issue::text as title,d.kind,
         null::text as team,null::text as case_id,q.status,d.created_at,d.expires_at
       from monolith.github_triage_actions d cross join lateral
         (select 'github'::text as provider,${effectiveStatus(true)} as status) q
       where $2::text in ('all','github') and $5::text is null and $6::text is null and ${base}
       order by d.created_at desc,d.id desc limit 26)
      union all
      (select d.id,q.provider,d.agent_id,d.case_id as title,d.action->>'kind' as kind,
         d.reviewer_team as team,d.case_id,q.status,d.created_at,d.expires_at
       from monolith.business_decisions d cross join lateral
         (select 'business'::text as provider,${effectiveStatus(false)} as status) q
       where $2::text in ('all','business') and ($5 is null or d.reviewer_team=$5)
         and ($6 is null or d.case_id=$6) and ${base}
       order by d.created_at desc,d.id desc limit 26)
    ) select * from review order by created_at desc,provider desc,id desc limit 26`, scopes);
    const decisions = result.rows.slice(0, 25);
    const last = decisions.at(-1);
    return { decisions, next: result.rows.length > decisions.length && last ? `${last.provider}:${last.id}` : null };
  });
}
