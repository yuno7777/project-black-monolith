import { configuredReviewerCounts } from "@/lib/business-connector";
import { businessBody, businessError, businessOperator } from "@/lib/business-http";
import { listBusinessPolicyRevisions, restoreBusinessPolicy, stageBusinessPolicyRollback } from "@/lib/business-store";
import { TriageError } from "@/lib/github-triage";
import { triageId } from "@/lib/github-triage-store";

export const runtime = "nodejs";
const headers = { "Cache-Control": "private, no-store" };

export async function GET(req: Request) {
  try {
    const operator = await businessOperator(req, "admin");
    if (operator instanceof Response) return operator;
    return Response.json(await listBusinessPolicyRevisions(operator.tenant_id), { headers });
  } catch (error) {
    return businessError(error);
  }
}

export async function POST(req: Request) {
  try {
    const operator = await businessOperator(req, "admin");
    if (operator instanceof Response) return operator;
    const { operation, targetRevision, stageId, reason } = await businessBody(
      req, ["operation"], ["targetRevision", "stageId", "reason"],
    );
    const { tenant_id: tenant, actor } = operator;
    if (operation === "preview" && typeof targetRevision === "number" && Number.isSafeInteger(targetRevision) &&
        targetRevision >= 0 && stageId === undefined && reason === undefined) {
      return Response.json(await stageBusinessPolicyRollback(tenant, actor, targetRevision, configuredReviewerCounts(tenant)), { headers });
    }
    if (operation === "restore" && targetRevision === undefined && typeof reason === "string" &&
        reason.trim() && reason.length <= 500 && !reason.includes("\0")) {
      return Response.json(await restoreBusinessPolicy(tenant, actor, triageId(stageId), reason.trim()), { headers });
    }
    throw new TriageError(422, "invalid business policy rollback request");
  } catch (error) {
    return businessError(error);
  }
}
