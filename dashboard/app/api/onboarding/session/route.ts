import { readSetupSession } from "@/lib/onboarding-session";
import { requireOperator } from "@/lib/route-auth";
import { isSetupId } from "@/lib/session-links";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  const identity = await requireOperator(req);
  if (identity instanceof Response) return identity;
  const params = new URL(req.url).searchParams;
  const agent = params.get("agent_id");
  const session = params.get("session_id");
  if (!isSetupId(agent) || !isSetupId(session)) {
    return Response.json({ error: "Enter valid agent and session IDs." }, { status: 422 });
  }
  try {
    const report = await readSetupSession(identity.tenant_id, agent, session);
    return Response.json(report, { headers: { "Cache-Control": "private, no-store" } });
  } catch (error) {
    console.error("failed to read the setup session", error instanceof Error ? error.name : "unknown");
    return Response.json({ error: "Session verification is temporarily unavailable." }, { status: 503 });
  }
}
