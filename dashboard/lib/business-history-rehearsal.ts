import {
  BusinessPolicyError, evaluateBusinessAction, parseBusinessAction, validateTemplateAction,
  type BusinessAction, type BusinessPolicy,
} from "@/lib/business-policy";

export type HistoricalProposal = {
  id: string; case_id: string; agent_id: string; template_id: string; action: unknown; created_at: Date;
};

type Change = "reviewer_team" | "approval_count" | "blocked" | "allowed";

function route(action: BusinessAction, policy: BusinessPolicy, reviewerCounts: ReadonlyMap<string, number>) {
  try {
    const result = evaluateBusinessAction(action, policy);
    return { allowed: true as const, reviewerTeam: result.reviewerTeam, requiredApprovals: result.requiredApprovals,
      configuredReviewers: reviewerCounts.get(result.reviewerTeam) ?? 0 };
  } catch (error) {
    if (error instanceof BusinessPolicyError) return { allowed: false as const, reason: error.message };
    throw error;
  }
}

export function rehearseBusinessHistory(proposals: readonly HistoricalProposal[], current: BusinessPolicy,
  draft: BusinessPolicy, reviewerCounts: ReadonlyMap<string, number>) {
  const summary = { sampled: proposals.length, changed: 0, teamChanged: 0, approvalsChanged: 0,
    newlyBlocked: 0, newlyAllowed: 0, draftCoverageGaps: 0, unavailable: 0 };
  const affectedAgents = new Set<string>();
  const rows = proposals.map(proposal => {
    const identity = { id: proposal.id, caseId: proposal.case_id, agentId: proposal.agent_id,
      createdAt: proposal.created_at.toISOString() };
    let action: BusinessAction;
    try {
      action = parseBusinessAction(proposal.action);
      validateTemplateAction(proposal.template_id, action);
    } catch (error) {
      if (!(error instanceof BusinessPolicyError)) throw error;
      summary.unavailable++;
      return { ...identity, available: false as const };
    }
    const active = route(action, current, reviewerCounts);
    const proposed = route(action, draft, reviewerCounts);
    const changes: Change[] = [];
    if (active.allowed && proposed.allowed) {
      if (active.reviewerTeam !== proposed.reviewerTeam) {
        changes.push("reviewer_team");
        summary.teamChanged++;
      }
      if (active.requiredApprovals !== proposed.requiredApprovals) {
        changes.push("approval_count");
        summary.approvalsChanged++;
      }
    } else if (active.allowed) {
      changes.push("blocked");
      summary.newlyBlocked++;
    } else if (proposed.allowed) {
      changes.push("allowed");
      summary.newlyAllowed++;
    }
    if (proposed.allowed && proposed.configuredReviewers < proposed.requiredApprovals) summary.draftCoverageGaps++;
    if (changes.length) {
      summary.changed++;
      affectedAgents.add(proposal.agent_id);
    }
    return { ...identity, available: true as const, kind: action.kind, current: active, draft: proposed, changes };
  });
  return { summary, affectedAgents: [...affectedAgents].sort(), rows };
}

export type HistoricalRehearsal = ReturnType<typeof rehearseBusinessHistory> & { days: number; limit: number };
