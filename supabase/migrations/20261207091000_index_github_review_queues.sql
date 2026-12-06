create index github_triage_pending_page_idx
  on monolith.github_triage_actions (tenant_id, expires_at, created_at desc, id desc)
  where status = 'pending';

create index github_triage_verification_page_idx
  on monolith.github_triage_actions (tenant_id, created_at desc, id desc)
  where reconciliation_outcome is null and status in ('uncertain', 'dispatching');
