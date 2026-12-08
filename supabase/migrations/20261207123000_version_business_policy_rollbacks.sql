alter table monolith.business_policies
  add column revision integer not null default 1 check (revision > 0);

create table monolith.business_policy_revisions (
  tenant_id text not null,
  revision integer not null check (revision > 0),
  policy jsonb not null,
  actor text not null,
  recorded_at timestamptz not null default clock_timestamp(),
  restored_from integer check (restored_from >= 0 and restored_from < revision),
  reason text,
  primary key (tenant_id, revision)
);

insert into monolith.business_policy_revisions (tenant_id, revision, policy, actor)
select tenant_id, revision, policy, 'migration-baseline' from monolith.business_policies;

create table monolith.business_policy_rollback_stages (
  tenant_id text not null,
  actor text not null,
  id uuid not null default gen_random_uuid(),
  active_revision integer not null,
  target_revision integer not null check (target_revision >= 0 and target_revision < active_revision),
  expires_at timestamptz not null,
  primary key (tenant_id, actor)
);

alter table monolith.business_policy_revisions enable row level security;
alter table monolith.business_policy_rollback_stages enable row level security;
create policy tenant_scope on monolith.business_policy_revisions to monolith_app
  using (tenant_id = nullif(current_setting('monolith.tenant_id', true), ''));
create policy tenant_scope on monolith.business_policy_rollback_stages to monolith_app
  using (tenant_id = nullif(current_setting('monolith.tenant_id', true), ''))
  with check (tenant_id = nullif(current_setting('monolith.tenant_id', true), ''));
revoke all on monolith.business_policy_revisions, monolith.business_policy_rollback_stages from public;
grant select on monolith.business_policy_revisions to monolith_app;
grant select, insert, update, delete on monolith.business_policy_rollback_stages to monolith_app;

create function monolith.advance_business_policy_revision() returns trigger
language plpgsql set search_path = pg_catalog as $$
begin
  if tg_op = 'INSERT' then
    new.revision := 1;
  elsif old.policy is distinct from new.policy then
    new.revision := old.revision + 1;
  else
    new.revision := old.revision;
  end if;
  return new;
end;
$$;

create function monolith.record_business_policy_revision() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if tg_op = 'UPDATE' then
    if new.revision = old.revision then return null; end if;
  end if;
  insert into monolith.business_policy_revisions
    (tenant_id, revision, policy, actor, restored_from, reason)
  values (new.tenant_id, new.revision, new.policy,
    coalesce(nullif(current_setting('monolith.business_policy_actor', true), ''), 'legacy-writer'),
    nullif(current_setting('monolith.business_policy_source', true), '')::integer,
    nullif(current_setting('monolith.business_policy_reason', true), ''));
  return null;
end;
$$;

revoke all on function monolith.advance_business_policy_revision(), monolith.record_business_policy_revision() from public;

create trigger advance_business_policy_revision before insert or update of policy on monolith.business_policies
for each row execute function monolith.advance_business_policy_revision();
create trigger record_business_policy_revision after insert or update of policy on monolith.business_policies
for each row execute function monolith.record_business_policy_revision();
