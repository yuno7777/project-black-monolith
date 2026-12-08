import { businessError, businessOperator } from "@/lib/business-http";
import { readCaseEvidence } from "@/lib/business-store";
import { downloadEvidence } from "@/lib/evidence-download";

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
    return downloadEvidence(bundle, `monolith-case-${caseId.replaceAll(":", "_")}.json`);
  } catch (error) {
    return businessError(error);
  }
}
