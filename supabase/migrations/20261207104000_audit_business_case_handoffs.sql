alter table monolith.business_activity
  add column handoff_from text,
  add column handoff_to text,
  add constraint business_activity_handoff check (
    case when event = 'case_transferred' then
      handoff_from is not null and handoff_to is not null
      and char_length(handoff_from) between 1 and 128
      and char_length(handoff_to) between 1 and 128
      and handoff_from <> handoff_to
    else handoff_from is null and handoff_to is null end
  );

grant insert (handoff_from, handoff_to) on monolith.business_activity to monolith_app;
