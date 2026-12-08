// GET /api/events — Server-Sent Events stream the browser subscribes to.
// Replays and streams events by default. Scoped callers receive invalidations.

import { requireOperator } from "@/lib/route-auth";
import { ensureLiveEventListener } from "@/lib/live-event-listener";
import { createEventStream } from "@/lib/sse-event-stream";
import { isSetupId } from "@/lib/session-links";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  const identity = await requireOperator(req);
  if (identity instanceof Response) return identity;
  const query = new URL(req.url).searchParams;
  const agent = query.get("agent_id");
  const session = query.get("session_id");
  if ((agent !== null || session !== null) && !(isSetupId(agent) && isSetupId(session))) {
    return Response.json({ error: "Enter valid agent and session IDs." }, { status: 422 });
  }
  const scope = agent && session ? { agentId: agent, sessionId: session } : undefined;
  try {
    await ensureLiveEventListener();
  } catch (error) {
    console.error("failed to start live event delivery", error);
    return Response.json({ error: "live event delivery is unavailable" }, { status: 503 });
  }

  return new Response(createEventStream(req, identity.tenant_id, undefined, undefined, scope), {
    headers: {
      "Content-Type": "text/event-stream",
      "Cache-Control": scope ? "private, no-store, no-transform" : "no-cache, no-transform",
      Connection: "keep-alive",
    },
  });
}
