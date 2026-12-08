import { reviewerTeams } from "@/lib/business-connector";
import { businessBody, businessError, businessOperator } from "@/lib/business-http";
import { escalateBusinessDeadline } from "@/lib/business-store";
import { TriageError } from "@/lib/github-triage";
import { triageId } from "@/lib/github-triage-store";

export const runtime = "nodejs";

export async function POST(req: Request) {
  try {
    const operator = await businessOperator(req, "analyst");
    if (operator instanceof Response) return operator;
    const { id, digest, note } = await businessBody(req, ["id", "digest", "note"]);
    if (typeof digest !== "string" || !/^[a-f0-9]{64}$/.test(digest) ||
        typeof note !== "string" || !note.trim() || note.length > 1000 || note.includes("\0")) {
      throw new TriageError(422, "a proposal digest and escalation reason are required");
    }
    const { actor, tenant_id: tenant } = operator;
    const decision = await escalateBusinessDeadline(tenant, actor, reviewerTeams(tenant, actor),
      operator.role === "admin", { id: triageId(id), digest, note: note.trim() });
    return Response.json({ decision });
  } catch (error) {
    return businessError(error);
  }
}
