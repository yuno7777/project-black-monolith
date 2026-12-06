import { githubConfig, TriageError, triageResponse } from "@/lib/github-triage";
import { readActionEvidence, reconcileAction, reviewAction, revokeActionSession, triageId } from "@/lib/github-triage-store";
import { jsonBodyError, readJsonBody } from "@/lib/request-body";
import { requireOperator } from "@/lib/route-auth";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const operator = await requireOperator(req, "viewer");
  if (operator instanceof Response) return operator;
  try {
    if (operator.actor === "auth-disabled") throw new TriageError(503, "GitHub triage is unavailable");
    const id = triageId((await params).id);
    const action = await readActionEvidence(operator.tenant_id, id);
    const evidence = {
      schema: "project-black-monolith/github-approval-evidence@1",
      exported_at: new Date().toISOString(),
      exported_by: operator.actor,
      action,
    };
    return new Response(`${JSON.stringify(evidence, null, 2)}\n`, {
      headers: {
        "content-type": "application/json; charset=utf-8",
        "content-disposition": `attachment; filename="monolith-approval-${id}.json"`,
        "cache-control": "private, no-store",
      },
    });
  } catch (error) {
    return triageResponse(error);
  }
}

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const operator = await requireOperator(req, "analyst");
  if (operator instanceof Response) return operator;
  try {
    const { id } = await params;
    const body = await readJsonBody(req, 4096) as Record<string, unknown> | null;
    if (!body || typeof body.digest !== "string" || !/^[a-f0-9]{64}$/.test(body.digest)) {
      throw new TriageError(422, "a digest and review decision are required");
    }
    if (body.decision === "reconcile") {
      if (operator.actor === "auth-disabled") throw new TriageError(503, "GitHub triage is unavailable");
      if (Object.keys(body).length !== 4 || (body.outcome !== "applied" && body.outcome !== "not_applied") ||
          typeof body.note !== "string" || !body.note.trim() ||
          Buffer.byteLength(body.note.trim(), "utf8") > 2048 || body.note.includes("\0")) {
        throw new TriageError(422, "a GitHub outcome and verification note are required");
      }
      const action = await reconcileAction(
        operator.tenant_id, triageId(id), body.digest, body.outcome, body.note.trim(), operator.actor,
      );
      return Response.json({ action });
    }
    if (Object.keys(body).length !== 2 ||
        (body.decision !== "approve" && body.decision !== "deny" && body.decision !== "revoke_session")) {
      throw new TriageError(422, "a digest and review decision are required");
    }
    if (body.decision === "revoke_session") {
      if (operator.actor === "auth-disabled") throw new TriageError(503, "GitHub triage is unavailable");
      const session = await revokeActionSession(operator.tenant_id, triageId(id), body.digest, operator.actor);
      return Response.json({ session });
    }
    const config = githubConfig();
    if (operator.tenant_id !== config.tenant) throw new TriageError(404, "action not found");
    const action = await reviewAction(config, triageId(id), body.digest, body.decision, operator.actor);
    return Response.json({ action });
  } catch (error) {
    return jsonBodyError(error) ?? triageResponse(error);
  }
}
