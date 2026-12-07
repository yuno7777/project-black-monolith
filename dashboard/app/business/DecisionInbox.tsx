import { useState } from "react";
import { zendeskActionTarget } from "@/lib/business-policy";
import type { BusinessWorkspace } from "@/lib/business-store";
import { actionNames, ActionPreview, type Save } from "./business-ui";
import { ConnectorRecovery } from "./ConnectorRecovery";

export type Filter = "all" | "expired" | "pending" | "due_soon" | "escalated" | "denied" | "changes_requested" | "uncertain" | "succeeded";
const options: Record<Filter, string> = {
  all: "All decisions", pending: "Awaiting review", expired: "Past deadline",
  due_soon: "Due within 5 minutes", escalated: "Escalated",
  uncertain: "Uncertain outcome", denied: "Denied", changes_requested: "Changes requested", succeeded: "Confirmed",
};
type Decision = BusinessWorkspace["decisions"][number];
type Choice = "approve" | "deny" | "request_changes" | "confirm" | "not_applied" | "escalate";

export function DecisionReview({ item, actor, busy, save, canReview, canEscalate, privateConnector }: {
  item: Decision; actor: string; busy: boolean; save: Save; canReview: boolean; canEscalate: boolean; privateConnector?: boolean;
}) {
  const [note, setNote] = useState("");
  const [choice, setChoice] = useState<Choice | null>(null);
  const confirming = choice === "confirm" || choice === "not_applied";
  const requiresNote = confirming || choice === "request_changes" || choice === "escalate";
  const dual = item.required_approvals === 2;
  const approvalStage = dual ? item.first_approved_by ? "final" : "first" : undefined;
  const alreadyApproved = dual && item.first_approved_by === actor;
  const label: Record<Choice, string> = { approve: approvalStage === "first" ? "Record first approval" : "Approve and send",
    deny: "Deny", request_changes: "Request changes",
    confirm: "Confirm applied", not_applied: "Confirm not applied", escalate: "Escalate deadline" };
  const actions: Choice[] = canReview && item.status === "pending" ? ["approve", "deny", "request_changes"] :
    canReview && item.status === "uncertain" ? ["confirm", "not_applied"] : [];
  if (canEscalate && item.status === "pending" && !item.escalated_at) actions.push("escalate");
  return <article className="biz-panel">
    <div className="biz-heading"><h3>{actionNames[item.action.kind]} · {item.case_id}</h3><span className="ops-state">{item.status.replaceAll("_", " ")}</span></div>
    <p>{item.agent_id} · {item.reviewer_team} review · {new Date(item.created_at).toLocaleString()}</p>
    <ActionPreview action={item.action} />
    <p>{item.reason}</p>
    {item.status === "pending" && <p>Review by {new Date(item.expires_at).toLocaleString()}</p>}
    {dual && <p>Two reviewers required{item.first_approved_by ? ` · First approval by ${item.first_approved_by}` : ""}</p>}
    {item.due_soon && <p>Due within 5 minutes</p>}
    {item.escalated_at && <p>Escalated by {item.escalated_by} · {new Date(item.escalated_at).toLocaleString()}</p>}
    {item.reference && <p>Confirmation reference <code>{item.reference}</code></p>}
    {item.reviewer && <p>Reviewed by {item.reviewer}</p>}
    <details><summary>Action details</summary><dl className="biz-fields"><div><dt>Decision ID</dt><dd>{item.id}</dd></div><div><dt>Session</dt><dd>{item.session_id}</dd></div><div><dt>Content digest</dt><dd>{item.digest}</dd></div></dl></details>
    {canReview && item.status === "uncertain" && (privateConnector || zendeskActionTarget(item.action)) &&
      <ConnectorRecovery id={item.id} digest={item.digest} busy={busy} save={save} privateConnector={privateConnector} />}
    {actions.length > 0 && <div className="biz-buttons">{actions.map((value) =>
      value === "approve" && alreadyApproved ? null : <button key={value} className="ghost-btn" disabled={busy}
        onClick={() => { setChoice(value); setNote(""); }}>{label[value]}</button>)}</div>}
    {choice && actions.includes(choice) && !(choice === "approve" && alreadyApproved) && <form className="biz-form biz-confirm" onSubmit={async (event) => {
      event.preventDefault();
      const exact = { id: item.id, digest: item.digest };
      const saved = choice === "escalate"
        ? await save("/decisions/escalation", { ...exact, note: note.trim() }, "Escalation recorded.")
        : await save("/decisions", { ...exact, decision: choice, ...(note.trim() ? { note: note.trim() } : {}),
          ...(choice === "approve" && approvalStage ? { approvalStage } : {}) },
        choice === "approve" && approvalStage === "first" ? "First approval recorded." : "Decision recorded.");
      if (saved) { setChoice(null); setNote(""); }
    }}>
      <h4>{label[choice]}</h4>
      {choice === "approve" && <p>{approvalStage === "first"
        ? "Record your approval. A different reviewer must approve before this action is sent."
        : "Confirm the exact action shown above will be sent to the configured connector."}</p>}
      {choice === "request_changes" && <p>The agent must submit a revised proposal for a new review.</p>}
      {choice === "escalate" && <p>Flag this proposal in the supervisors&apos; Escalated queue.</p>}
      {confirming && <p>Check the connected system. This records your finding without sending the action again.</p>}
      {choice !== "approve" && <label>{confirming ? "Verification evidence" : choice === "request_changes" ? "Requested changes" :
        choice === "escalate" ? "Escalation reason" : "Decision note (optional)"}<textarea maxLength={1000} value={note} required={requiresNote} onChange={(event) => setNote(event.target.value)} /></label>}
      <div className="biz-buttons"><button className="biz-primary" disabled={busy || (requiresNote && !note.trim())}>
        {choice === "escalate" ? "Confirm escalation" : choice === "approve" && approvalStage === "first"
          ? "Confirm first approval" : "Confirm decision"}</button><button type="button" className="ghost-btn" onClick={() => setChoice(null)}>Cancel</button></div>
    </form>}
  </article>;
}

export function DecisionInbox({ decisions, operator, filter, setFilter, search, submitSearch, busy, save, privateConnector }: {
  decisions: Decision[]; operator: { actor: string; role: string; teams: string[] }; filter: Filter; setFilter: (v: Filter) => void;
  search: string; submitSearch: (value: string) => void; busy: boolean; save: Save; privateConnector: boolean;
}) {
  return <><form className="biz-panel biz-grid" onSubmit={(event) => {
    event.preventDefault();
    submitSearch(String(new FormData(event.currentTarget).get("decisionSearch") ?? "").trim());
  }}>
    <label>Status<select disabled={busy} value={filter} onChange={(event) => setFilter(event.target.value as Filter)}>{Object.entries(options).map(([key, value]) => <option key={key} value={key}>{value}</option>)}</select></label>
    <label>Find a decision<input key={search} name="decisionSearch" type="search" defaultValue={search}
      maxLength={128} disabled={busy} placeholder="Case, agent, team, or decision ID" /></label>
    <div><button className="ghost-btn" disabled={busy}>Search decisions</button></div>
  </form>
    {decisions.length === 0 && <p className="biz-empty">No business actions match this view.</p>}
    {decisions.map((item) => {
      const canReview = operator.role !== "viewer" && operator.teams.includes(item.reviewer_team);
      return <DecisionReview key={`${item.id}:${item.status}:${item.first_approved_at}`} item={item} actor={operator.actor} busy={busy} save={save}
        canReview={canReview} canEscalate={canReview || operator.role === "admin"} privateConnector={privateConnector} />;
    })}
  </>;
}
