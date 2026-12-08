"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";
import type { BusinessWorkspace } from "@/lib/business-store";
import OperatorBadge from "../components/OperatorBadge";
import { Rail } from "../components/Sidebar";
import ThemeToggle from "../components/ThemeToggle";
import { AgentDirectory } from "./AgentDirectory";
import { CaseInbox, Pager } from "./CaseInbox";
import { DecisionInbox, type Filter } from "./DecisionInbox";
import { PolicyPractice } from "./PolicyPractice";
import { PrivateConnectorSetup } from "./PrivateConnectorSetup";
import { SupervisorReport } from "./SupervisorReport";
import { ZendeskSetup } from "./ZendeskSetup";
import { businessRequest, type Save } from "./business-ui";
import "./business.css";

type DecisionPage = Pick<BusinessWorkspace, "decisions" | "next">;
type ActivityPage = Pick<BusinessWorkspace, "activity" | "activityNext">;
type Workspace = BusinessWorkspace & {
  privateConnector: boolean;
  operator: { actor: string; role: string; teams: string[] };
  decisionPage?: DecisionPage & { cursors: string[] };
  activityPage?: ActivityPage & { cursors: string[] };
};
const sections = ["Decision inbox", "Cases", "Agents", "Policies & practice", "Connector setup", "Activity & reports"] as const;

function BusinessPage({ initialId }: { initialId: string }) {
  const [workspace, setWorkspace] = useState<Workspace | null>(null);
  const [section, setSection] = useState<(typeof sections)[number]>("Decision inbox");
  const [zendeskTicket, setZendeskTicket] = useState("");
  const [filter, setFilter] = useState<Filter>(initialId ? "all" : "pending");
  const [search, setSearch] = useState("");
  const [focusedId, setFocusedId] = useState(initialId);
  const [revision, setRevision] = useState(0);
  const [loadingPage, setLoadingPage] = useState(false);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const content = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    const query = new URLSearchParams();
    if (filter !== "all") query.set("status", filter);
    if (focusedId) query.set("id", focusedId);
    if (search) query.set("search", search);
    businessRequest<Workspace>(`?${query}`, undefined, controller.signal).then((data) => {
      if (!controller.signal.aborted) setWorkspace(data);
    }).catch((failure: Error) => {
      if (!controller.signal.aborted) { setError(failure.message); setWorkspace(null); }
    }).finally(() => { if (!controller.signal.aborted) setBusy(false); });
    return () => controller.abort();
  }, [filter, focusedId, revision, search]);

  function refresh() {
    setBusy(true); setError(""); setNotice(""); setRevision((value) => value + 1);
  }

  async function loadPage(list: "decisions" | "activity", cursors: string[]) {
    if (!workspace || busy || loadingPage) return;
    setLoadingPage(true); setError("");
    try {
      const query = new URLSearchParams({ view: list });
      const cursor = cursors.at(-1);
      if (list === "decisions") {
        if (filter !== "all") query.set("status", filter);
        if (focusedId) query.set("id", focusedId);
        if (search) query.set("search", search);
        if (cursor) query.set("before", cursor);
        const page = await businessRequest<DecisionPage>(`?${query}`);
        setWorkspace((current) => current === workspace ? { ...current, decisionPage: { ...page, cursors } } : current);
      } else {
        if (cursor) query.set("activityBefore", cursor);
        const page = await businessRequest<ActivityPage>(`?${query}`);
        setWorkspace((current) => current === workspace ? { ...current, activityPage: { ...page, cursors } } : current);
      }
      content.current?.scrollTo({ top: 0 });
    } catch (failure) { setError((failure as Error).message); }
    finally { setLoadingPage(false); }
  }
  const save: Save = async (path, body, message) => {
    setBusy(true); setError(""); setNotice("");
    let saved = false;
    try { await businessRequest(path, body); saved = true; setNotice(message); }
    catch (failure) { setError((failure as Error).message); }
    setRevision((value) => value + 1);
    return saved;
  };

  function openCases(status: Filter, query = "") {
    const changed = status !== filter || query !== focusedId || search !== "";
    if (changed) { setBusy(true); setWorkspace(null); setError(""); }
    setFilter(status); setFocusedId(query); setSearch(""); setSection("Decision inbox");
  }

  function submitSearch(value: string) {
    if (value === search && !focusedId) return;
    setBusy(true); setError(""); setSearch(value); setFocusedId("");
  }

  const decisions = workspace?.decisionPage ?? workspace;
  const activity = workspace?.activityPage ?? workspace;

  return <div className="frame"><div className="app two-col"><Rail />
    <main className="main operations-page biz-page">
      <div className="topbar"><h1>Business workspace</h1><div className="topbar-right">
        <button className="ghost-btn" disabled={busy} onClick={() => void refresh()}>Refresh</button><OperatorBadge /><ThemeToggle />
      </div></div>
      <nav aria-label="Business workspace" className="biz-nav">{sections.filter((name) => name !== "Connector setup" || workspace?.operator.role === "admin").map((name) => <button key={name} aria-current={section === name ? "page" : undefined} onClick={() => { setSection(name); setNotice(""); setZendeskTicket(""); }}>{name}</button>)}</nav>
      <div className="content-scroll operations-scroll biz-content" aria-busy={busy || loadingPage} ref={content}>
        {error && <p className="ops-error" role="alert">{error}</p>}{notice && <p role="status" className="biz-notice">{notice}</p>}
        {busy && !workspace && <p>Loading workspace…</p>}
        {workspace && <>
          {section === "Decision inbox" && decisions && <>
            {focusedId && <div className="biz-heading"><span>Decision {focusedId}</span><button className="ghost-btn" onClick={() => openCases("all")}>Clear selection</button></div>}
            <DecisionInbox decisions={decisions.decisions} operator={workspace.operator} filter={filter} setFilter={openCases} search={search} submitSearch={submitSearch} busy={busy || loadingPage} save={save} privateConnector={workspace.privateConnector} />
            {(decisions.next || workspace.decisionPage?.cursors.length) ? <Pager cursors={workspace.decisionPage?.cursors ?? []}
              setCursors={(cursors) => void loadPage("decisions", cursors)} next={decisions.next} disabled={busy || loadingPage} /> : null}
          </>}
          {section === "Cases" && <CaseInbox operator={workspace.operator} revision={revision} busy={busy} save={save} privateConnector={workspace.privateConnector} />}
          {section === "Agents" && <AgentDirectory agents={workspace.agents} activity={workspace.activity} admin={workspace.operator.role === "admin"} busy={busy} save={save} zendeskTicket={zendeskTicket} />}
          {section === "Connector setup" && workspace.operator.role === "admin" && (workspace.privateConnector ? <PrivateConnectorSetup /> : <ZendeskSetup openAgents={(recipient) => {
            setZendeskTicket(recipient);
            setSection("Agents");
          }} />)}
          {section === "Policies & practice" && <PolicyPractice key={workspace.policyRevision} policy={workspace.policy}
            policyRevision={workspace.policyRevision} admin={workspace.operator.role === "admin"} busy={busy} save={save} />}
          {section === "Activity & reports" && activity && <>
            <SupervisorReport agents={workspace.agents} revision={revision} openDecision={(id) => openCases("all", id)} />
            <h2>Decision outcomes</h2>
            <div className="biz-metrics">{([
              ["pending", "Awaiting review"], ["due_soon", "Due within 5 minutes"], ["escalated", "Escalated"],
              ["overdue", "Past deadline"], ["denied", "Denied"],
              ["changes_requested", "Changes requested"], ["uncertain", "Uncertain outcome"], ["succeeded", "Confirmed"],
            ] as const).map(([status, label]) => <button key={status} onClick={() => openCases(status === "overdue" ? "expired" : status)}><span>{label}</span><strong>{workspace.report[status]}</strong></button>)}</div>
            <p>Average review time · {workspace.report.mean_review_seconds == null ? "No reviews yet" : `${Math.round(workspace.report.mean_review_seconds / 60)} min`}</p>
            <h2>Recent activity</h2>
            {activity.activity.length === 0 ? <p className="biz-empty">No business activity on this page.</p> : <ol className="biz-timeline">{activity.activity.map((item) => <li key={item.id}>
              <strong>{item.event.replaceAll("_", " ")}</strong><span>{item.actor} · {new Date(item.created_at).toLocaleString()}</span>
              {item.note && <p>{item.note}</p>}
              {item.decision_id && <button className="ghost-btn" onClick={() => openCases("all", item.decision_id!)}>View decision</button>}
            </li>)}</ol>}
            {(activity.activityNext || workspace.activityPage?.cursors.length) ? <Pager cursors={workspace.activityPage?.cursors ?? []}
              setCursors={(cursors) => void loadPage("activity", cursors)} next={activity.activityNext} disabled={busy || loadingPage} /> : null}
          </>}
        </>}
      </div>
    </main></div></div>;
}

function FocusedBusiness() {
  const id = useSearchParams().get("id") ?? "";
  return <BusinessPage key={id} initialId={id} />;
}

export default function Page() {
  return <Suspense fallback={null}><FocusedBusiness /></Suspense>;
}
