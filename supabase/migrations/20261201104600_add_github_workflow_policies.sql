create table monolith.github_workflow_policies (
  tenant_id text not null,
  agent_id text not null,
  revision integer not null check (revision > 0),
  policy jsonb not null check (jsonb_typeof(policy) = 'object'),
  published_by text not null,
  published_at timestamptz not null default clock_timestamp(),
  primary key (tenant_id, agent_id, revision)
);

alter table monolith.github_workflow_policies enable row level security;
create policy github_workflow_policies_tenant on monolith.github_workflow_policies to monolith_app
  using (tenant_id = nullif(current_setting('monolith.tenant_id', true), ''))
  with check (tenant_id = nullif(current_setting('monolith.tenant_id', true), ''));
revoke all on monolith.github_workflow_policies from public;
grant select, insert on monolith.github_workflow_policies to monolith_app;

alter table monolith.github_triage_actions
  add column blocked_by_workflow_policy boolean not null default false;
grant update (blocked_by_workflow_policy) on monolith.github_triage_actions to monolith_app;
