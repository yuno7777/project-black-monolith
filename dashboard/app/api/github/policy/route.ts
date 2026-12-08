import { parseGitHubPolicy, policyIdentity, previewGitHubPolicy, publishGitHubPolicy, readGitHubPolicy, reviewerIdentity } from "@/lib/github-policy";
import { TriageError, triageResponse } from "@/lib/github-triage";
import { jsonBodyError, readJsonBody } from "@/lib/request-body";
import { requireOperator } from "@/lib/route-auth";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

async function admin(req: Request) {
  const identity = await requireOperator(req, "admin");
  if (identity instanceof Response) return identity;
  if (identity.actor === "auth-disabled") return Response.json({ error: "operator authentication is required" }, { status: 403 });
  return identity;
}

export async function GET(req: Request) {
  const identity = await admin(req);
  if (identity instanceof Response) return identity;
  try {
    const agent = new URL(req.url).searchParams.get("agent");
    if (!policyIdentity(agent)) throw new TriageError(422, "a valid agent ID is required");
    return Response.json(await readGitHubPolicy(identity.tenant_id, agent));
  } catch (error) {
    return triageResponse(error);
  }
}

export async function POST(req: Request) {
  const identity = await admin(req);
  if (identity instanceof Response) return identity;
  try {
    const input = await readJsonBody(req, 32 * 1024) as Record<string, unknown> | null;
    if (!input || !policyIdentity(input.agent) || Object.keys(input).length !== 4) {
      throw new TriageError(422, "an agent and workflow policy operation are required");
    }
    const policy = parseGitHubPolicy(input.policy);
    if (input.operation === "preview" && reviewerIdentity(input.reviewer)) {
      const current = await readGitHubPolicy(identity.tenant_id, input.agent);
      return Response.json({ revision: current.revision, checks: previewGitHubPolicy(current.policy, policy, input.reviewer) });
    }
    if (input.operation === "publish" && typeof input.expectedRevision === "number" &&
        Number.isInteger(input.expectedRevision) && input.expectedRevision >= 0 && input.expectedRevision < 2 ** 31 - 1) {
      return Response.json(await publishGitHubPolicy(identity.tenant_id, input.agent, identity.actor, policy, input.expectedRevision));
    }
    throw new TriageError(422, "specify a reviewer for preview or a current revision for publish");
  } catch (error) {
    return jsonBodyError(error) ?? triageResponse(error);
  }
}
