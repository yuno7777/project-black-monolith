create table monolith.agent_incident_pauses (
  id uuid primary key default gen_random_uuid(),
  tenant_id text not null,
  agent_id text not null,
  paused_at timestamptz not null default clock_timestamp(),
  paused_by text not null,
  reason text not null check (octet_length(reason) between 1 and 512),
  incident_sessions text[] not null,
  resumed_at timestamptz,
  resumed_by text,
  check ((resumed_at is null) = (resumed_by is null))
);

create unique index agent_incident_pauses_active_idx
  on monolith.agent_incident_pauses (tenant_id, agent_id) where resumed_at is null;
create index agent_incident_pauses_history_idx
  on monolith.agent_incident_pauses (tenant_id, agent_id, paused_at desc);

alter table monolith.agent_incident_pauses enable row level security;
create policy agent_incident_pauses_tenant on monolith.agent_incident_pauses to monolith_app
  using (tenant_id = nullif(current_setting('monolith.tenant_id', true), ''))
  with check (tenant_id = nullif(current_setting('monolith.tenant_id', true), ''));

revoke all on monolith.agent_incident_pauses from public;
grant select, insert on monolith.agent_incident_pauses to monolith_app;
grant update (resumed_at, resumed_by) on monolith.agent_incident_pauses to monolith_app;
