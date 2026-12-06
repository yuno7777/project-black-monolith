import { businessError, businessOperator } from "@/lib/business-http";
import { readCaseEvidence } from "@/lib/business-store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  try {
    const operator = await businessOperator(req, "viewer");
    if (operator instanceof Response) return operator;
    const caseId = new URL(req.url).searchParams.get("caseId") ?? "";
    const evidence = await readCaseEvidence(operator.tenant_id, caseId);
    const bundle = {
      schema: "project-black-monolith/business-case-evidence@1",
      exported_at: new Date().toISOString(),
      exported_by: operator.actor,
      ...evidence,
    };
    return new Response(`${JSON.stringify(bundle, null, 2)}\n`, {
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="monolith-case-${caseId.replaceAll(":", "_")}.json"`,
        "Cache-Control": "private, no-store",
      },
    });
  } catch (error) {
    return businessError(error);
  }
}
