alter table monolith.business_agents
  add column zendesk_tickets text[] not null default '{}'
  check (cardinality(zendesk_tickets) <= 50);

grant insert (zendesk_tickets), update (zendesk_tickets) on monolith.business_agents to monolith_app;
