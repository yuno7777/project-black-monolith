import { TriageError } from "@/lib/github-triage";
import { requireOperator } from "@/lib/route-auth";
import { unifiedReview } from "@/lib/unified-review";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  const operator = await requireOperator(req, "viewer");
  if (operator instanceof Response) return operator;
  if (operator.actor === "auth-disabled") return Response.json({ error: "Operator authentication is required." }, { status: 403 });
  try {
    const page = await unifiedReview(operator.tenant_id, new URL(req.url).searchParams);
    return Response.json(page, { headers: { "Cache-Control": "private, no-store" } });
  } catch (error) {
    if (error instanceof TriageError) return Response.json({ error: error.message }, { status: error.status });
    console.error("unified review queue failed", error instanceof Error ? error.name : "unknown");
    return Response.json({ error: "The review queue is unavailable." }, { status: 503 });
  }
}
