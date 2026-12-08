alter table monolith.revoked_sessions
  add column retired_at timestamptz,
  add column retired_by text,
  add column retirement_reason text,
  add constraint retired_session_is_permanent check (
    (retired_at is null and retired_by is null and retirement_reason is null)
    or (retired_at is not null and retired_by is not null and retirement_reason is not null and restored_at is null)
  );

create function monolith.protect_retired_session() returns trigger
language plpgsql set search_path = pg_catalog as $$
begin
  if tg_op = 'DELETE' then
    raise exception using errcode = '23514', constraint = 'retired_session_is_permanent',
      message = 'Retired workload sessions cannot be deleted';
  end if;
  if (new.tenant_id,new.agent_id,new.session_id,new.retired_at,new.retired_by,new.retirement_reason)
       is distinct from
     (old.tenant_id,old.agent_id,old.session_id,old.retired_at,old.retired_by,old.retirement_reason) then
    raise exception using errcode = '23514', constraint = 'retired_session_is_permanent',
      message = 'Retired workload session identity and evidence are immutable';
  end if;
  return new;
end;
$$;

revoke all on function monolith.protect_retired_session() from public;
create trigger protect_retired_session before update or delete on monolith.revoked_sessions
for each row when (old.retired_at is not null)
execute function monolith.protect_retired_session();
