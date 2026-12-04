import { checkZendeskTicket, lookupZendeskReceipt, reviewerTeams } from "@/lib/business-connector";
import { businessBody, businessError, businessOperator } from "@/lib/business-http";
import { businessRecoveryAction, reviewBusinessAction } from "@/lib/business-store";
import { TriageError } from "@/lib/github-triage";
import { triageId } from "@/lib/github-triage-store";

export const runtime = "nodejs";

export async function POST(req: Request) {
  try {
    const operator = await businessOperator(req, "analyst");
    if (operator instanceof Response) return operator;
    const { operation, ticket, id, digest } = await businessBody(req, ["operation"], ["ticket", "id", "digest"]);
    const tenant = operator.tenant_id;
    if (operation === "check" && id === undefined && digest === undefined) {
      if (operator.role !== "admin") throw new TriageError(403, "admin role is required");
      return Response.json(await checkZendeskTicket(tenant, ticket));
    }
    if (!(operation === "receipt" || operation === "confirm") || ticket !== undefined ||
        typeof digest !== "string" || !/^[a-f0-9]{64}$/.test(digest)) {
      throw new TriageError(422, "invalid Zendesk request");
    }

    const decisionId = triageId(id);
    const teams = reviewerTeams(tenant, operator.actor);
    if (!teams.length) throw new TriageError(403, "review team membership is required");
    const action = await businessRecoveryAction(tenant, teams, decisionId, digest);
    const reference = await lookupZendeskReceipt(tenant, decisionId, action);
    if (operation === "receipt") return Response.json({ reference });
    if (!reference) throw new TriageError(409, "Zendesk could not confirm delivery");

    const result = await reviewBusinessAction(tenant, operator.actor, teams, {
      id: decisionId, digest, decision: "confirm",
      note: `Verified Zendesk receipt ${reference}`, providerReference: reference,
    }, async () => { throw new Error("Zendesk recovery cannot dispatch an action"); });
    return Response.json({ decision: result });
  } catch (error) {
    return businessError(error);
  }
}
