import { configuredReviewerCounts } from "@/lib/business-connector";
import { businessBody, businessError, businessOperator } from "@/lib/business-http";
import { parseBusinessPolicy } from "@/lib/business-policy";
import { historicalBusinessRehearsal } from "@/lib/business-store";
import { TriageError } from "@/lib/github-triage";

export const runtime = "nodejs";

export async function POST(req: Request) {
  try {
    const operator = await businessOperator(req, "viewer");
    if (operator instanceof Response) return operator;
    const { draftPolicy, days = 30, limit = 25 } = await businessBody(req, ["draftPolicy"], ["days", "limit"]);
    if (typeof days !== "number" || typeof limit !== "number") {
      throw new TriageError(422, "invalid policy history window or sample size");
    }
    const result = await historicalBusinessRehearsal(operator.tenant_id, parseBusinessPolicy(draftPolicy),
      configuredReviewerCounts(operator.tenant_id), days, limit);
    return Response.json(result, { headers: { "Cache-Control": "private, no-store" } });
  } catch (error) {
    return businessError(error);
  }
}
