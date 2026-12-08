import { businessError, businessOperator } from "@/lib/business-http";
import { businessSupervisorReport } from "@/lib/business-store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  try {
    const operator = await businessOperator(req, "viewer");
    if (operator instanceof Response) return operator;
    const query = new URL(req.url).searchParams;
    const report = await businessSupervisorReport(operator.tenant_id, query.get("team"), query.get("agent"), query.get("metric"));
    return Response.json(report, { headers: { "Cache-Control": "private, no-store" } });
  } catch (error) {
    return businessError(error);
  }
}
