create index business_report_open_decisions on monolith.business_decisions (tenant_id, created_at, id)
  where status in ('pending','uncertain','dispatching');
create index business_report_recent_reviews on monolith.business_decisions (tenant_id, reviewed_at desc, id desc)
  where reviewed_at is not null;
create index business_report_access_blocks on monolith.business_activity (tenant_id, created_at desc, id desc)
  where event = 'agent_access_blocked';
