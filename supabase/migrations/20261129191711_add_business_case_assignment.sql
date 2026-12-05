alter table monolith.business_cases add column assignee text;

grant update (assignee) on monolith.business_cases to monolith_app;

create index business_decisions_case_history
  on monolith.business_decisions (tenant_id, case_id, created_at desc, id desc);
