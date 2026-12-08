alter table monolith.agent_incident_pauses
  add column signoff_required boolean not null default false,
  add column recovery_note text;

-- Existing pause records retain their original recovery contract.
alter table monolith.agent_incident_pauses alter column signoff_required set default true;
alter table monolith.agent_incident_pauses
  add constraint agent_incident_recovery_note check (
    (recovery_note is null and (resumed_at is null or not signoff_required))
    or (resumed_at is not null and octet_length(btrim(recovery_note)) between 1 and 512
      and recovery_note is not null)
  );

revoke insert on monolith.agent_incident_pauses from monolith_app;
grant insert (tenant_id, agent_id, paused_by, reason, incident_sessions)
  on monolith.agent_incident_pauses to monolith_app;
grant update (recovery_note) on monolith.agent_incident_pauses to monolith_app;

create function monolith.protect_agent_recovery_record() returns trigger
language plpgsql set search_path = pg_catalog as $$
begin
  raise exception using errcode = '23514', constraint = 'agent_incident_recovery_immutable',
    message = 'Completed agent recovery records cannot be edited';
end;
$$;

revoke all on function monolith.protect_agent_recovery_record() from public;
create trigger protect_agent_recovery_record before update on monolith.agent_incident_pauses
for each row when (old.resumed_at is not null)
execute function monolith.protect_agent_recovery_record();
