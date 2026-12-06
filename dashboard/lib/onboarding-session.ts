import { withTenantDb } from "@/lib/db";
import { EVENT_CLASSES } from "@/lib/event-classification";
import { getMemoryEventsForTenant } from "@/lib/event-store";
import { KNOWN_MODULES, type ModuleName } from "@/lib/types";

const PROTECTED_TYPES = [
  "baseline_registered", "tools_list_changed", "retrieval", "generation_completed", "secret_operation_executed",
  ...Object.keys(EVENT_CLASSES).filter((eventType) => EVENT_CLASSES[eventType] === "detection"),
];
const PROTECTED_TYPE_SET = new Set(PROTECTED_TYPES);

export type SetupSession = {
  agent_id: string;
  session_id: string;
  modules: Array<{ module: ModuleName; events: number; protected_events: number }>;
};

export async function readSetupSession(tenant: string, agent: string, session: string): Promise<SetupSession> {
  const modules = KNOWN_MODULES.map((module) => ({ module, events: 0, protected_events: 0 }));
  if (!process.env.DATABASE_URL) {
    for (const event of getMemoryEventsForTenant(tenant)) {
      if (event.agent_id !== agent || event.session_id !== session) continue;
      const layer = modules.find(({ module }) => module === event.module);
      if (!layer) continue;
      layer.events += 1;
      if (PROTECTED_TYPE_SET.has(event.event_type)) layer.protected_events += 1;
    }
  } else {
    const records = await withTenantDb(tenant, async (db) => {
      const result = await db.query<{ module: ModuleName; events: number; protected_events: number }>(
        `select module, count(*)::int as events,
                (count(*) filter (where event_type = any($4::text[])))::int as protected_events
           from monolith.security_events
          where tenant_id = $1 and agent_id = $2 and session_id = $3
          group by module`,
        [tenant, agent, session, PROTECTED_TYPES],
      );
      return result.rows;
    });
    for (const layer of modules) {
      const record = records.find(({ module }) => module === layer.module);
      if (record) {
        layer.events = record.events;
        layer.protected_events = record.protected_events;
      }
    }
  }
  return { agent_id: agent, session_id: session, modules };
}
