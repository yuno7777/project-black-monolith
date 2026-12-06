import { reviewerTeams } from "@/lib/business-connector";
import { businessBody, businessError, businessOperator } from "@/lib/business-http";
import { assignBusinessCase, businessCases } from "@/lib/business-store";
import { TriageError } from "@/lib/github-triage";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  try {
    const operator = await businessOperator(req, "viewer");
    if (operator instanceof Response) return operator;
    const { actor, tenant_id: tenant } = operator;
    const teams = operator.role === "viewer" ? [] : reviewerTeams(tenant, actor);
    const query = new URL(req.url).searchParams;
    return Response.json(await businessCases(tenant, actor, teams, query.get("filter") ?? "all",
      query.get("search")?.trim() ?? "", query.get("after") ?? undefined), {
      headers: { "Cache-Control": "private, no-store" },
    });
  } catch (error) {
    return businessError(error);
  }
}

export async function POST(req: Request) {
  try {
    const operator = await businessOperator(req, "analyst");
    if (operator instanceof Response) return operator;
    const { caseId, operation } = await businessBody(req, ["caseId", "operation"]);
    if (typeof caseId !== "string" || !(operation === "claim" || operation === "release")) {
      throw new TriageError(422, "invalid case assignment request");
    }
    const { actor, tenant_id: tenant } = operator;
    return Response.json(await assignBusinessCase(tenant, actor, reviewerTeams(tenant, actor),
      operator.role === "admin", caseId, operation));
  } catch (error) {
    return businessError(error);
  }
}
