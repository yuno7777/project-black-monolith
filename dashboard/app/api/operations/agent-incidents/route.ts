import {
  assignedAgentIncidents, handoffAgentIncident, pauseAgent, readAgentIncident,
  resumeAgent, retireWorkloadSession, validIncidentAgent,
} from "@/lib/agent-incidents";
import { TriageError } from "@/lib/github-triage";
import { jsonBodyError, readJsonBody } from "@/lib/request-body";
import { requireOperator } from "@/lib/route-auth";
import { downloadEvidence } from "@/lib/evidence-download";
import { triageId } from "@/lib/github-triage-store";
import { configuredReviewOperators } from "@/lib/operator-auth";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

async function admin(req: Request) {
  const identity = await requireOperator(req, "admin");
  if (identity instanceof Response) return identity;
  if (identity.actor === "auth-disabled") return Response.json({ error: "operator authentication is required" }, { status: 403 });
  return identity;
}

function unavailable(error: unknown) {
  if (error instanceof TriageError) return Response.json({ error: error.message }, { status: error.status });
  console.error("agent incident operation failed", error);
  return Response.json({ error: "agent incident controls are temporarily unavailable" }, { status: 503 });
}

export async function GET(req: Request) {
  const identity = await admin(req);
  if (identity instanceof Response) return identity;
  const query = new URL(req.url).searchParams;
  const headers = { "Cache-Control": "no-store" };
  try {
    if (query.get("view") === "assigned" && !query.has("agent") && !query.has("download")) {
      return Response.json(await assignedAgentIncidents(identity.tenant_id, identity.actor), { headers });
    }
    const agent = query.get("agent");
    if (!validIncidentAgent(agent) || query.has("view")) {
      return Response.json({ error: "a valid agent ID or the assigned view is required" }, { status: 422 });
    }
    const evidence = await readAgentIncident(identity.tenant_id, agent);
    if (query.get("download") === "1") {
      return downloadEvidence({
        schema: "project-black-monolith/agent-incident-evidence@1",
        exported_by: identity.actor,
        ...evidence,
      }, `agent-incident-${agent.replaceAll(":", "_")}.json`);
    }
    const eligibleOwners = [...configuredReviewOperators(identity.tenant_id, "admin"), identity.actor];
    return Response.json({ ...evidence, eligible_owners: [...new Set(eligibleOwners)].sort() }, { headers });
  } catch (error) {
    return unavailable(error);
  }
}

export async function POST(req: Request) {
  const identity = await admin(req);
  if (identity instanceof Response) return identity;
  try {
    const body = await readJsonBody(req, 4096) as Record<string, unknown> | null;
    if (body && validIncidentAgent(body.agent) && body.operation === "pause" && Object.keys(body).length === 3 &&
        typeof body.reason === "string" && body.reason.trim() &&
        !body.reason.includes("\0") && Buffer.byteLength(body.reason.trim(), "utf8") <= 512) {
      const pause = await pauseAgent(identity.tenant_id, body.agent, identity.actor, body.reason.trim());
      return Response.json({ pause });
    }
    if (body && validIncidentAgent(body.agent) && body.operation === "resume" && Object.keys(body).length === 2) {
      const pause = await resumeAgent(identity.tenant_id, body.agent, identity.actor);
      return Response.json({ pause });
    }
    if (body && validIncidentAgent(body.agent) && body.operation === "resume" && Object.keys(body).length === 4 &&
        typeof body.note === "string" && body.note.trim() && !body.note.includes("\0") &&
        Buffer.byteLength(body.note.trim(), "utf8") <= 512) {
      const pause = await resumeAgent(identity.tenant_id, body.agent, identity.actor, {
        pauseId: triageId(body.pauseId).toLowerCase(), note: body.note.trim(),
      });
      return Response.json({ pause });
    }
    if (body && body.operation === "retire_session" && Object.keys(body).length === 4 &&
        validIncidentAgent(body.agent) && validIncidentAgent(body.session) &&
        typeof body.reason === "string" && body.reason.trim() && !body.reason.includes("\0") &&
        Buffer.byteLength(body.reason.trim(), "utf8") <= 512) {
      const retired = await retireWorkloadSession(identity.tenant_id, body.agent, body.session, identity.actor, body.reason.trim());
      return Response.json({ retired });
    }
    if (body && body.operation === "handoff" && Object.keys(body).length === 6 && validIncidentAgent(body.agent) &&
        typeof body.revision === "number" && Number.isInteger(body.revision) && body.revision >= 0 && body.revision < 2147483647 &&
        typeof body.owner === "string" && body.owner.length <= 128 && !body.owner.includes("\0") &&
        typeof body.reason === "string" && body.reason.trim() && !body.reason.includes("\0") &&
        Buffer.byteLength(body.reason.trim(), "utf8") <= 512) {
      if (body.owner !== identity.actor && !configuredReviewOperators(identity.tenant_id, "admin").has(body.owner)) {
        return Response.json({ error: "The next owner must be an administrator in this tenant." }, { status: 422 });
      }
      const handoff = await handoffAgentIncident(identity.tenant_id, body.agent, identity.actor, {
        pauseId: triageId(body.pauseId).toLowerCase(), revision: body.revision, owner: body.owner, reason: body.reason.trim(),
      });
      return Response.json({ handoff });
    }
    return Response.json({ error: "specify a valid pause, resume, handoff, or session retirement" }, { status: 422 });
  } catch (error) {
    return jsonBodyError(error) ?? unavailable(error);
  }
}
