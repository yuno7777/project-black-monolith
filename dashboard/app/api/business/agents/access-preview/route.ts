import { previewZendeskAccess } from "@/lib/business-store";
import { businessBody, businessError, businessOperator } from "@/lib/business-http";

export const runtime = "nodejs";

export async function POST(req: Request) {
  try {
    const operator = await businessOperator(req, "admin");
    if (operator instanceof Response) return operator;
    const { agentId, recipient } = await businessBody(req, ["agentId", "recipient"]);
    return Response.json(await previewZendeskAccess(operator.tenant_id, agentId, recipient), {
      headers: { "Cache-Control": "no-store" },
    });
  } catch (error) {
    return businessError(error);
  }
}
