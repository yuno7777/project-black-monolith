import { githubConfig, githubWorkload, issueNumber, readIssue, TriageError, triageResponse } from "@/lib/github-triage";
import { withTenantDb } from "@/lib/db";
import { currentGitHubPolicy, githubPolicyDecision, lockGitHubPolicy } from "@/lib/github-policy";
import { lockSession, sessionRevokedIn } from "@/lib/incident-store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: Request, { params }: { params: Promise<{ issue: string }> }) {
  try {
    const config = githubConfig();
    const identity = githubWorkload(req, config.tenant);
    const { issue } = await params;
    const number = issueNumber(/^\d+$/.test(issue) ? Number(issue) : null);
    const { tenant, agent, session } = identity;
    const item = await withTenantDb(tenant, async db => {
      await lockSession(db, tenant, agent, session);
      await lockGitHubPolicy(db, tenant, agent);
      if (await sessionRevokedIn(db, tenant, agent, session)) {
        throw new TriageError(403, "workload session is revoked");
      }
      const { policy } = await currentGitHubPolicy(db, tenant, agent);
      if (githubPolicyDecision(policy, "read") === "blocked") {
        throw new TriageError(403, "the agent workflow policy blocks issue reads");
      }
      return readIssue(config, number);
    });
    return Response.json(item);
  } catch (error) {
    return triageResponse(error);
  }
}
