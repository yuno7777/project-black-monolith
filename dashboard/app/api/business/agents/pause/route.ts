import { pauseBusinessAgent } from "@/lib/business-store";
import { businessBody, businessError, businessOperator } from "@/lib/business-http";

export const runtime = "nodejs";

export async function POST(req: Request) {
  try {
    const operator = await businessOperator(req, "admin");
    if (operator instanceof Response) return operator;
    const { agentId } = await businessBody(req, ["agentId"]);
    return Response.json(await pauseBusinessAgent(operator.tenant_id, operator.actor, agentId));
  } catch (error) {
    return businessError(error);
  }
}
