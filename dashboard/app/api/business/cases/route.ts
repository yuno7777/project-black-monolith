import { reviewerTeams } from "@/lib/business-connector";
import { businessBody, businessError, businessOperator } from "@/lib/business-http";
import { assignBusinessCase, businessCases, businessCaseTransferOptions } from "@/lib/business-store";
import { TriageError } from "@/lib/github-triage";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  try {
    const operator = await businessOperator(req, "viewer");
    if (operator instanceof Response) return operator;
    const { actor, tenant_id: tenant } = operator;
    const query = new URL(req.url).searchParams;
    const transferCaseId = query.get("transferCaseId");
    const headers = { "Cache-Control": "private, no-store" };
    if (transferCaseId !== null) {
      if (operator.role === "viewer") throw new TriageError(403, "reviewer access is required");
      return Response.json(await businessCaseTransferOptions(tenant, actor, operator.role === "admin", transferCaseId), { headers });
    }
    const teams = operator.role === "viewer" ? [] : reviewerTeams(tenant, actor);
    return Response.json(await businessCases(tenant, actor, teams, query.get("filter") ?? "all",
      query.get("search")?.trim() ?? "", query.get("after") ?? undefined), { headers });
  } catch (error) {
    return businessError(error);
  }
}

export async function POST(req: Request) {
  try {
    const operator = await businessOperator(req, "analyst");
    if (operator instanceof Response) return operator;
    const { caseId, operation, recipient, expectedAssignee } = await businessBody(
      req, ["caseId", "operation"], ["recipient", "expectedAssignee"],
    );
    if (typeof caseId !== "string") throw new TriageError(422, "invalid case assignment request");
    const { actor, tenant_id: tenant } = operator;
    const admin = operator.role === "admin";
    if (operation === "transfer" && typeof recipient === "string" && recipient.length > 0 && recipient.length <= 128 &&
        typeof expectedAssignee === "string" && expectedAssignee.length > 0 && expectedAssignee.length <= 128) {
      return Response.json(await assignBusinessCase(tenant, actor, [], admin, caseId,
        { operation, recipient, expectedAssignee }));
    }
    if ((operation === "claim" || operation === "release") && recipient === undefined && expectedAssignee === undefined) {
      return Response.json(await assignBusinessCase(tenant, actor, reviewerTeams(tenant, actor), admin, caseId, { operation }));
    }
    throw new TriageError(422, "invalid case assignment request");
  } catch (error) {
    return businessError(error);
  }
}
