alter table monolith.business_decisions
  add column escalated_at timestamptz,
  add column escalated_by text,
  add constraint business_decision_escalation check (
    (escalated_at is null and escalated_by is null) or
    (escalated_at is not null and escalated_by is not null
      and char_length(escalated_by) between 1 and 128
      and escalated_at < expires_at)
  );

grant update (escalated_at, escalated_by) on monolith.business_decisions to monolith_app;
