alter table monolith.business_agents
  add column daily_write_limit integer check (daily_write_limit between 0 and 100000);
grant insert (daily_write_limit), update (daily_write_limit) on monolith.business_agents to monolith_app;

-- Retain only the current UTC counter per agent. Decision history lives in business_activity.
create table monolith.business_agent_write_usage (
  tenant_id text not null,
  agent_id text not null,
  budget_day date not null,
  reserved integer not null check (reserved > 0),
  primary key (tenant_id, agent_id),
  foreign key (tenant_id, agent_id) references monolith.business_agents
);

alter table monolith.business_agent_write_usage enable row level security;
create policy tenant_scope on monolith.business_agent_write_usage to monolith_app
  using (tenant_id = nullif(current_setting('monolith.tenant_id', true), ''));
revoke all on monolith.business_agent_write_usage from public, monolith_app;
grant select on monolith.business_agent_write_usage to monolith_app;

-- Lock approvals during backfill and trigger installation so a legacy writer cannot slip through.
lock table monolith.business_decisions in share row exclusive mode;
insert into monolith.business_agent_write_usage (tenant_id, agent_id, budget_day, reserved)
select d.tenant_id, d.agent_id, (statement_timestamp() at time zone 'UTC')::date,
  count(distinct d.id)::integer
from monolith.business_activity a
join monolith.business_decisions d on (d.tenant_id, d.id) = (a.tenant_id, a.decision_id)
where a.event = 'dispatching'
  and a.created_at >= date_trunc('day', statement_timestamp(), 'UTC')
group by d.tenant_id, d.agent_id;

create function monolith.reserve_business_agent_write() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare
  write_limit integer;
  utc_day date;
begin
  select daily_write_limit into strict write_limit
    from monolith.business_agents
    where tenant_id = new.tenant_id and agent_id = new.agent_id;
  utc_day := (clock_timestamp() at time zone 'UTC')::date;

  if write_limit is distinct from 0 then
    insert into monolith.business_agent_write_usage as usage (tenant_id, agent_id, budget_day, reserved)
      values (new.tenant_id, new.agent_id, utc_day, 1)
    on conflict (tenant_id, agent_id) do update
      set budget_day = excluded.budget_day,
        reserved = case when usage.budget_day = excluded.budget_day then usage.reserved + 1 else 1 end
      where usage.budget_day <= excluded.budget_day
        and (write_limit is null or usage.budget_day < excluded.budget_day or usage.reserved < write_limit);
    if found then
      return new;
    end if;
  end if;

  raise exception using
    errcode = '23514',
    constraint = 'business_agent_daily_write_limit',
    message = 'Agent daily write budget exhausted';
end;
$$;

revoke all on function monolith.reserve_business_agent_write() from public;
create trigger reserve_business_agent_write
before update of status on monolith.business_decisions
for each row when (old.status = 'pending' and new.status = 'dispatching')
execute function monolith.reserve_business_agent_write();
