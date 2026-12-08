import { downloadEvidence } from "@/lib/evidence-download";
import { exportIncidentEvidence } from "@/lib/incident-store";
import { requireOperator } from "@/lib/route-auth";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function GET(
  req: Request,
  { params }: { params: Promise<{ eventId: string }> },
) {
  const identity = await requireOperator(req);
  if (identity instanceof Response) return identity;
  const { eventId } = await params;
  // The event id reaches the database as a uuid parameter and the response
  // filename, so it is validated before either. Without this a malformed id
  // is a server fault (invalid input syntax for type uuid) rather than a
  // rejected request, and the raw path segment lands in a header.
  if (!UUID_PATTERN.test(eventId)) {
    return Response.json({ error: "event id must be a uuid" }, { status: 422 });
  }
  try {
    const payload = await exportIncidentEvidence(eventId, identity.tenant_id, identity.actor);
    if (!payload) {
      return Response.json({ error: "no such event in the ledger" }, { status: 404 });
    }
    const { integrity, ...body } = payload;
    return downloadEvidence(body, `monolith-evidence-${eventId}.json`, integrity);
  } catch (error) {
    console.error("failed to export incident evidence", error);
    return Response.json({ error: "evidence export is temporarily unavailable" }, { status: 503 });
  }
}
