import { useId } from "react";
import type { HistoricalRehearsal } from "@/lib/business-history-rehearsal";
import { actionNames } from "./business-ui";

const changeNames = {
  reviewer_team: "Team change",
  approval_count: "Approval count change",
  blocked: "Would be blocked",
  allowed: "Would be allowed",
};

type AvailableRow = Extract<HistoricalRehearsal["rows"][number], { available: true }>;

function describeRoute(route: AvailableRow["current"]) {
  if (!route.allowed) return `Blocked · ${route.reason}`;
  const approvals = route.requiredApprovals === 1 ? "1 approval" : "2 approvals";
  return `${route.reviewerTeam} · ${approvals} · ${route.configuredReviewers} configured`;
}

export function HistoricalRehearsalResults({ result, title = "Historical rehearsal results" }: {
  result: HistoricalRehearsal; title?: string;
}) {
  const { summary } = result;
  const agentCount = result.affectedAgents.length;
  const heading = useId();
  return <section className="biz-form" aria-labelledby={heading}>
    <h3 id={heading}>{title}</h3>
    <p role="status">{summary.changed} of {summary.sampled} sampled proposals would change · {agentCount} {agentCount === 1 ? "agent" : "agents"} affected</p>
    {summary.sampled === 0 ? <p>No proposals in the selected window.</p> : <>
      <dl className="biz-fields">
        <div><dt>Team changes</dt><dd>{summary.teamChanged}</dd></div>
        <div><dt>Approval count changes</dt><dd>{summary.approvalsChanged}</dd></div>
        <div><dt>Newly blocked</dt><dd>{summary.newlyBlocked}</dd></div>
        <div><dt>Newly allowed</dt><dd>{summary.newlyAllowed}</dd></div>
        <div><dt>Draft reviewer coverage gaps</dt><dd>{summary.draftCoverageGaps}</dd></div>
        <div><dt>Unavailable proposals</dt><dd>{summary.unavailable}</dd></div>
      </dl>
      <div className="biz-history-scroll">
        <table className="biz-history-table" aria-label="Proposal routing comparison">
          <thead><tr><th scope="col">Proposal</th><th scope="col">Active policy</th><th scope="col">Draft policy</th><th scope="col">Impact</th></tr></thead>
          <tbody>{result.rows.map((row) => <tr key={row.id}>
            <th scope="row">{row.caseId}<span>{row.agentId}{row.available ? ` · ${actionNames[row.kind]}` : ""}</span>
              <span>{new Date(row.createdAt).toLocaleString()}</span></th>
            {row.available ? <>
              <td>{describeRoute(row.current)}</td>
              <td>{describeRoute(row.draft)}</td>
              <td>{row.changes.length ? row.changes.map(change => changeNames[change]).join(" · ") : "Same route"}</td>
            </> : <td colSpan={3}>Proposal could not be evaluated.</td>}
          </tr>)}</tbody>
        </table>
      </div>
    </>}
  </section>;
}
