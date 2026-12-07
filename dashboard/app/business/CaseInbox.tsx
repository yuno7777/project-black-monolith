import { useEffect, useState } from "react";
import { BUSINESS_TEMPLATES } from "@/lib/business-policy";
import type { BusinessCase, BusinessWorkspace } from "@/lib/business-store";
import { DecisionReview } from "./DecisionInbox";
import { businessRequest, type Save } from "./business-ui";

type Operator = { actor: string; role: string; teams: string[] };
type CasePage = { cases: BusinessCase[]; next: string | null };
type History = Pick<BusinessWorkspace, "decisions" | "next" | "activity">;

function usePage<T>(path: string, revision: number) {
  const key = `${revision}:${path}`;
  const [result, setResult] = useState<{ key: string; data?: T; error?: string }>();
  useEffect(() => {
    const controller = new AbortController();
    businessRequest<T>(path, undefined, controller.signal)
      .then((data) => { if (!controller.signal.aborted) setResult({ key, data }); })
      .catch((error: Error) => {
        if (!controller.signal.aborted) setResult({ key, error: error.message });
      });
    return () => controller.abort();
  }, [key, path]);
  return result?.key === key ? result : undefined;
}

export function Pager({ cursors, setCursors, next, disabled }: {
  cursors: string[]; setCursors: (cursors: string[]) => void; next?: string | null; disabled: boolean;
}) {
  return <nav className="biz-buttons" aria-label="History pages">
    <span role="status">Page {cursors.length + 1}</span>
    <button className="ghost-btn" disabled={disabled || !cursors.length}
      onClick={() => setCursors(cursors.slice(0, -1))}>Previous page</button>
    <button className="ghost-btn" disabled={disabled || !next}
      onClick={() => { if (next) setCursors([...cursors, next]); }}>Next page</button>
  </nav>;
}

function CaseHistory({ caseId, operator, revision, busy, save, close, privateConnector }: {
  caseId: string; operator: Operator; revision: number; busy: boolean; save: Save; close: () => void; privateConnector: boolean;
}) {
  const [cursors, setCursors] = useState<string[]>([]);
  const query = new URLSearchParams({ caseId, view: "case" });
  const before = cursors.at(-1);
  if (before) query.set("before", before);
  const result = usePage<History>(`?${query}`, revision);
  return <>
    <div className="biz-heading">
      <h2 className="biz-case-id">Case {caseId}</h2>
      <div className="biz-buttons">
        <a className="ghost-btn" download href={`/api/business/cases/evidence?${new URLSearchParams({ caseId })}`}>
          Download case evidence
        </a>
        <button className="ghost-btn" onClick={close}>Back to cases</button>
      </div>
    </div>
    {!result && <p role="status">Loading decision history…</p>}
    {result?.error && <p role="alert" className="ops-error">{result.error}</p>}
    {result?.data?.decisions.length === 0 && <p className="biz-empty">No decisions on this page.</p>}
    {result?.data?.decisions.map((item) => {
      const canReview = operator.role !== "viewer" && operator.teams.includes(item.reviewer_team);
      return <DecisionReview key={`${item.id}:${item.status}:${item.first_approved_at}`} item={item} actor={operator.actor} busy={busy} save={save}
        canReview={canReview} canEscalate={canReview || operator.role === "admin"} privateConnector={privateConnector} />;
    })}
    <Pager cursors={cursors} setCursors={setCursors} next={result?.data?.next} disabled={busy || !result} />
    {result?.data?.activity.length ? <section className="biz-panel">
      <h3>Recent case activity</h3>
      <ol className="biz-timeline">{result.data.activity.map((item) => <li key={item.id}>
        <strong>{item.event.replaceAll("_", " ")}</strong>
        <span>{item.actor} · {new Date(item.created_at).toLocaleString()}</span>
        {item.note && <p>{item.note}</p>}
      </li>)}</ol>
    </section> : null}
  </>;
}

function zendeskLink(recipient: string | null) {
  const match = recipient?.match(/^zendesk:([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?):([1-9][0-9]{0,17})$/);
  return match ? `https://${match[1]}.zendesk.com/agent/tickets/${match[2]}` : null;
}

function TransferForm({ caseId, revision, busy, save, close }: {
  caseId: string; revision: number; busy: boolean; save: Save; close: () => void;
}) {
  const result = usePage<{ assignee: string; recipients: string[] }>(
    `/cases?${new URLSearchParams({ transferCaseId: caseId })}`, revision,
  );
  const options = result?.data;
  return <div className="biz-form biz-confirm">
    {!result && <p role="status">Loading available reviewers…</p>}
    {result?.error && <p className="ops-error" role="alert">{result.error}</p>}
    {options && (options.recipients.length ? <form className="biz-form" onSubmit={async (event) => {
      event.preventDefault();
      const recipient = String(new FormData(event.currentTarget).get("recipient") ?? "");
      if (await save("/cases", { operation: "transfer", caseId, recipient, expectedAssignee: options.assignee },
        "Case transferred.")) close();
    }}>
      <p>Current owner · {options.assignee}</p>
      <label>Transfer to<select name="recipient" defaultValue="" required disabled={busy}>
        <option value="" disabled>Choose a reviewer</option>
        {options.recipients.map((recipient) => <option key={recipient}>{recipient}</option>)}
      </select></label>
      <button className="biz-primary" disabled={busy}>Confirm transfer</button>
    </form> : <p>No other configured reviewers match this case.</p>)}
    <button type="button" className="ghost-btn" onClick={close} disabled={busy}>Cancel transfer</button>
  </div>;
}

export function CaseInbox({ operator, revision, busy, save, privateConnector }: {
  operator: Operator; revision: number; busy: boolean; save: Save; privateConnector: boolean;
}) {
  const [selected, setSelected] = useState<string>();
  const [transfer, setTransfer] = useState<string>();
  const [filter, setFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [cursors, setCursors] = useState<string[]>([]);
  const query = new URLSearchParams({ filter, search });
  const after = cursors.at(-1);
  if (after) query.set("after", after);
  const result = usePage<CasePage>(`/cases?${query}`, revision);

  if (selected) return <CaseHistory caseId={selected} operator={operator} revision={revision}
    busy={busy} save={save} close={() => setSelected(undefined)} privateConnector={privateConnector} />;

  return <>
    <form className="biz-panel biz-grid" onSubmit={(event) => {
      event.preventDefault();
      setSearch(String(new FormData(event.currentTarget).get("search") ?? "").trim());
      setCursors([]);
    }}>
      <label>Case filter<select value={filter} onChange={(event) => {
        setFilter(event.target.value); setCursors([]);
      }}>
        <option value="all">All cases</option>
        <option value="unassigned">Unassigned</option>
        <option value="mine">Assigned to me</option>
        <option value="needs_review">Awaiting review</option>
        {operator.role !== "viewer" && <option value="my_review">Awaiting my team&apos;s review</option>}
        <option value="uncertain">Uncertain outcome</option>
      </select></label>
      <label>Find a case<input name="search" type="search" maxLength={128} placeholder="Case ID or latest ticket" /></label>
      <div><button className="ghost-btn">Search cases</button></div>
    </form>
    {!result && <p role="status">Loading cases…</p>}
    {result?.error && <p role="alert" className="ops-error">{result.error}</p>}
    {result?.data?.cases.length === 0 && <p className="biz-empty">No cases match this view.</p>}
    {result?.data?.cases.map((item) => {
      const source = zendeskLink(item.recipient);
      const claim = operator.role !== "viewer" && item.can_claim && !item.assignee;
      const release = operator.role !== "viewer" && item.assignee && (operator.role === "admin" || item.assignee === operator.actor);
      return <article className="biz-panel" key={item.case_id}>
        <div className="biz-heading">
          <h3 className="biz-case-id">{item.case_id}</h3>
          <span className="ops-state">{item.assignee ? `Assigned to ${item.assignee}` : "Unassigned"}</span>
        </div>
        <p>{BUSINESS_TEMPLATES.find((template) => template.id === item.template_id)?.name} · {item.pending} awaiting review · {item.uncertain} uncertain</p>
        {item.pending_teams.length > 0 && <p>Review teams · {item.pending_teams.join(", ")}</p>}
        <div className="biz-buttons">
          <button className="ghost-btn" onClick={() => setSelected(item.case_id)}>View decisions</button>
          {source && <a className="ghost-btn" href={source} target="_blank" rel="noreferrer">Open latest Zendesk ticket</a>}
          {claim && <button className="ghost-btn" disabled={busy} onClick={() => void save(
            "/cases", { operation: "claim", caseId: item.case_id }, "Case assigned to you.",
          )}>Claim case</button>}
          {release && <button className="ghost-btn" disabled={busy} onClick={() => void save(
            "/cases", { operation: "release", caseId: item.case_id }, "Case released.",
          )}>Release case</button>}
          {release && transfer !== item.case_id && <button className="ghost-btn" disabled={busy}
            onClick={() => setTransfer(item.case_id)}>Transfer case</button>}
        </div>
        {release && transfer === item.case_id && <TransferForm caseId={item.case_id} revision={revision}
          busy={busy} save={save} close={() => setTransfer(undefined)} />}
      </article>;
    })}
    <Pager cursors={cursors} setCursors={setCursors} next={result?.data?.next} disabled={busy || !result} />
  </>;
}
