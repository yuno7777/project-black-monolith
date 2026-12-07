alter table monolith.business_decisions
  add column required_approvals smallint not null default 1 check (required_approvals in (1, 2)),
  add column first_approved_by text,
  add column first_approved_at timestamptz,
  add constraint business_first_approval check (
    (first_approved_by is null and first_approved_at is null) or
    (required_approvals = 2 and first_approved_by is not null and first_approved_at is not null
      and char_length(first_approved_by) between 1 and 128)
  ),
  add constraint business_dispatch_approval_quorum check (
    required_approvals = 1 or status not in ('dispatching', 'uncertain', 'succeeded', 'failed') or
    (first_approved_by is not null and reviewer is not null and reviewer <> first_approved_by
      and reviewed_at is not null and first_approved_at <= reviewed_at)
  );

-- Keep the quorum attached to the proposal even during an application rollback.
create function monolith.set_business_approval_quorum() returns trigger
language plpgsql set search_path = pg_catalog as $$
begin
  new.required_approvals := case when exists (
    select 1 from monolith.business_policies p
    where p.tenant_id = new.tenant_id and (p.policy->'twoReviewerActions') ? (new.action->>'kind')
  ) then 2 else 1 end;
  return new;
end;
$$;

revoke all on function monolith.set_business_approval_quorum() from public;
grant execute on function monolith.set_business_approval_quorum() to monolith_app;

create trigger set_business_approval_quorum before insert on monolith.business_decisions
for each row execute function monolith.set_business_approval_quorum();

grant update (first_approved_by, first_approved_at) on monolith.business_decisions to monolith_app;
