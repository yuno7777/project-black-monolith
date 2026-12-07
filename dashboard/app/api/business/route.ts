import { businessHistory, businessWorkspace } from "@/lib/business-store";
import { BUSINESS_TEMPLATES } from "@/lib/business-policy";
import { businessOperator, businessError } from "@/lib/business-http";
import { reviewerTeams, usesPrivateConnector } from "@/lib/business-connector";
import { TriageError } from "@/lib/github-triage";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  try {
    const operator = await businessOperator(req, "viewer");
    if (operator instanceof Response) return operator;
    const search = new URL(req.url).searchParams;
    const page = {
      before: search.get("before") ?? undefined,
      activityBefore: search.get("activityBefore") ?? undefined,
      status: search.get("status") ?? undefined,
      id: search.get("id") ?? undefined,
      caseId: search.get("caseId") ?? undefined,
      search: search.get("search") ?? undefined,
    };
    const headers = { "Cache-Control": "private, no-store" };
    const view = search.get("view");
    if (view === "decisions" || view === "activity" || view === "case") {
      return Response.json(await businessHistory(operator.tenant_id, page, view), { headers });
    }
    if (view !== null) throw new TriageError(422, "invalid business workspace view");
    const teams = reviewerTeams(operator.tenant_id, operator.actor);
    const workspace = await businessWorkspace(operator.tenant_id, page);
    let privateConnector = false;
    try { privateConnector = usesPrivateConnector(operator.tenant_id); }
    catch { /* An invalid connector configuration does not prevent reviewing history. */ }
    return Response.json({ ...workspace, templates: BUSINESS_TEMPLATES,
      privateConnector, operator: { role: operator.role, actor: operator.actor, teams } }, { headers });
  } catch (error) {
    return businessError(error);
  }
}
