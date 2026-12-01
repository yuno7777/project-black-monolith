alter table monolith.github_triage_actions
  add column reconciliation_outcome text,
  add column reconciled_by text,
  add column reconciled_at timestamptz,
  add column reconciliation_note text,
  add constraint github_triage_reconciliation_complete check (
    (reconciliation_outcome is null and reconciled_by is null
      and reconciled_at is null and reconciliation_note is null)
    or
    (reconciliation_outcome is not null and reconciliation_outcome in ('applied', 'not_applied')
      and reconciled_by is not null and reconciled_at is not null
      and reconciliation_note is not null and octet_length(reconciliation_note) between 1 and 2048)
  );

create index github_triage_uncertain_issue_idx
  on monolith.github_triage_actions (tenant_id, lower(repository), issue, kind)
  where status in ('dispatching', 'uncertain');

grant update (reconciliation_outcome, reconciled_by, reconciled_at, reconciliation_note)
  on monolith.github_triage_actions to monolith_app;
