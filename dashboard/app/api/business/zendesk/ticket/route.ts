import { readZendeskForWorkload } from "@/lib/business-store";
import { businessBody, businessError, businessWorkload } from "@/lib/business-http";

export const runtime = "nodejs";

export async function POST(req: Request) {
  try {
    const workload = businessWorkload(req);
    const { recipient } = await businessBody(req, ["recipient"]);
    return Response.json(await readZendeskForWorkload(workload, recipient), { headers: { "Cache-Control": "no-store" } });
  } catch (error) {
    return businessError(error);
  }
}
