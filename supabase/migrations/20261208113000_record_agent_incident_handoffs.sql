create unique index agent_incident_pauses_scoped_id_idx
  on monolith.agent_incident_pauses (tenant_id, agent_id, id);

create table monolith.agent_incident_handoffs (
  tenant_id text not null,
  agent_id text not null,
  pause_id uuid not null,
  revision integer not null check (revision > 0),
  from_actor text not null,
  to_actor text not null check (length(to_actor) between 1 and 128),
  changed_by text not null,
  reason text not null check (octet_length(reason) between 1 and 512),
  changed_at timestamptz not null default clock_timestamp(),
  primary key (tenant_id, agent_id, pause_id, revision),
  foreign key (tenant_id, agent_id, pause_id) references monolith.agent_incident_pauses (tenant_id, agent_id, id),
  check (from_actor <> to_actor)
);

create index agent_incident_handoffs_history_idx
  on monolith.agent_incident_handoffs (tenant_id, agent_id, changed_at desc);

alter table monolith.agent_incident_handoffs enable row level security;
create policy agent_incident_handoffs_tenant on monolith.agent_incident_handoffs to monolith_app
  using (tenant_id = nullif(current_setting('monolith.tenant_id', true), ''))
  with check (tenant_id = nullif(current_setting('monolith.tenant_id', true), ''));

revoke all on monolith.agent_incident_handoffs from public;
grant select, insert on monolith.agent_incident_handoffs to monolith_app;
