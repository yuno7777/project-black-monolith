import { useEffect, useState } from "react";
import type { BusinessAgent, BusinessReport, BusinessReportMetric } from "@/lib/business-store";
import { businessRequest } from "./business-ui";

const labels: Record<BusinessReportMetric, string> = {
  backlog: "Awaiting review",
  turnaround: "Average review time",
  denials: "Denied in the past 7 days",
  receipts: "Unresolved receipts",
  blocked: "Access blocked in the past 7 days",
};

function duration(seconds: number | null) {
  if (seconds === null) return "—";
  const minutes = Math.max(0, Math.round(seconds / 60));
  return minutes >= 60 ? `${Math.floor(minutes / 60)} hr ${minutes % 60} min` : `${minutes} min`;
}

export function SupervisorReport({ agents, revision, openDecision }: {
  agents: BusinessAgent[]; revision: number; openDecision: (id: string) => void;
}) {
  const [scope, setScope] = useState({ team: "", agent: "" });
  const [metric, setMetric] = useState<BusinessReportMetric | null>(null);
  const [result, setResult] = useState<{ report: BusinessReport; key: string; scopeKey: string } | null>(null);
  const [failure, setFailure] = useState<{ message: string; key: string } | null>(null);
  const query = new URLSearchParams();
  if (scope.team) query.set("team", scope.team);
  if (scope.agent) query.set("agent", scope.agent);
  const scopeKey = `${revision}|${query}`;
  if (metric) query.set("metric", metric);
  const path = `/report?${query}`;
  const key = `${revision}|${path}`;
  const report = result?.scopeKey === scopeKey ? result.report : undefined;
  const error = failure?.key === key ? failure.message : undefined;
  const loading = result?.key !== key && !error;

  useEffect(() => {
    const controller = new AbortController();
    businessRequest<BusinessReport>(path, undefined, controller.signal).then((data) => {
      if (!controller.signal.aborted) { setResult({ report: data, key, scopeKey }); setFailure(null); }
    }).catch((reason: Error) => {
      if (!controller.signal.aborted) setFailure({ message: reason.message, key });
    });
    return () => controller.abort();
  }, [key, path, scopeKey]);

  const values = report && {
    backlog: report.backlog,
    turnaround: duration(report.mean_review_seconds),
    denials: report.denials,
    receipts: report.receipts,
    blocked: report.blocked,
  };

  return <section aria-labelledby="supervisor-report-title" className="biz-panel">
    <h2 id="supervisor-report-title">Supervisor report</h2>
    <form className="biz-form" onSubmit={(event) => {
      event.preventDefault();
      const fields = new FormData(event.currentTarget);
      setScope({ team: String(fields.get("team") ?? "").trim(), agent: String(fields.get("agent") ?? "") });
      setMetric(null);
    }}>
      <div className="biz-grid">
        <label>Reviewer team<input name="team" placeholder="All teams" maxLength={128} /></label>
        <label>Report agent<select name="agent">
          <option value="">All agents</option>
          {agents.map((agent) => <option key={agent.agent_id}>{agent.agent_id}</option>)}
        </select></label>
      </div>
      <div className="biz-buttons"><button className="ghost-btn" type="submit">Apply report filters</button></div>
    </form>
    <p>{scope.team || "All teams"} · {scope.agent || "All agents"}</p>
    {loading && <p role="status">Loading report…</p>}
    {error && <p className="ops-error" role="alert">{error}</p>}
    {report && values && <>
      <div className="biz-metrics">{(Object.keys(labels) as BusinessReportMetric[]).map((name) => values[name] === null ? null :
        <button key={name} type="button" aria-pressed={metric === name} onClick={() => setMetric(metric === name ? null : name)}>
          <span>{labels[name]}</span><strong>{values[name]}</strong>
        </button>)}</div>
      <p>Oldest awaiting review · {duration(report.oldest_pending_seconds)}. Average review time covers {report.turnaround} reviews from the past 7 days.</p>
      {scope.team && <p>Access blocks are recorded before team assignment. Clear the reviewer team filter to see them.</p>}
      {metric && result?.key === key && <div>
        <h3>{labels[metric]}</h3>
        {report.decisions.length === 0 && report.blocks.length === 0 && <p>No matching records.</p>}
        {report.decisions.length > 0 && <ol className="biz-timeline">{report.decisions.map((item) => <li key={item.id}>
          <strong>{item.case_id}</strong><span>{item.agent_id} · {item.reviewer_team} · {item.status.replaceAll("_", " ")}</span>
          <span>Submitted {new Date(item.created_at).toLocaleString()}
            {metric === "turnaround" && item.reviewed_at &&
              ` · Reviewed in ${duration((Date.parse(item.reviewed_at) - Date.parse(item.created_at)) / 1000)}`}</span>
          <button className="ghost-btn" type="button" onClick={() => openDecision(item.id)}>View decision</button>
        </li>)}</ol>}
        {report.blocks.length > 0 && <ol className="biz-timeline">{report.blocks.map((item) => <li key={item.id}>
          <strong>{item.actor}</strong><span>{new Date(item.created_at).toLocaleString()}</span>
        </li>)}</ol>}
        {(report.decisions.length === 15 || report.blocks.length === 15) && <p>Showing up to 15 matching records.</p>}
      </div>}
    </>}
  </section>;
}
