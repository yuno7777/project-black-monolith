import { saveBusinessPolicy } from "@/lib/business-store";
import { parseBusinessPolicy } from "@/lib/business-policy";
import { businessBody, businessOperator, businessError } from "@/lib/business-http";
import { TriageError } from "@/lib/github-triage";

export const runtime = "nodejs";

export async function POST(req: Request) {
  try {
    const operator = await businessOperator(req, "admin");
    if (operator instanceof Response) return operator;
    const { policy: value, expectedRevision } = await businessBody(req, ["policy"], ["expectedRevision"]);
    if (expectedRevision !== undefined && (typeof expectedRevision !== "number" ||
        !Number.isSafeInteger(expectedRevision) || expectedRevision < 0)) {
      throw new TriageError(422, "invalid active policy revision");
    }
    const policy = await saveBusinessPolicy(operator.tenant_id, operator.actor, parseBusinessPolicy(value), expectedRevision);
    return Response.json({ policy });
  } catch (error) {
    return businessError(error);
  }
}
