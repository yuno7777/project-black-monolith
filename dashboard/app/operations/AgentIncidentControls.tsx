"use client";

import { useState } from "react";
import "./agent-incidents.css";

const endpoint = "/api/operations/agent-incidents";
type Action = { id: string; kind: string; status: string; repository?: string; issue?: number; case_id?: string };
type Evidence = {
  agent_id: string;
  paused: boolean;
  pauses: Array<{ id: string; paused_by: string; paused_at: string; reason: string; resumed_at: string | null; resumed_by: string | null }>;
  revoked_sessions: Array<{ session_id: string }>;
  source_scope: { available: false } | { available: true; sources: string[]; truncated: boolean };
  github_actions: Action[];
  business_actions: Action[];
  events: Array<{ event_id: string; module: string; event_type: string; session_id: string | null }>;
};

async function readAgent(agent: string): Promise<Evidence> {
  const response = await fetch(`${endpoint}?agent=${encodeURIComponent(agent)}`, { cache: "no-store" });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "Could not load agent evidence.");
  return result;
}

export default function AgentIncidentControls() {
  const [agent, setAgent] = useState("");
  const [evidence, setEvidence] = useState<Evidence | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function inspect() {
    setBusy(true);
    setEvidence(null);
    setError("");
    setReason("");
    try {
      setEvidence(await readAgent(agent.trim()));
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function change(operation: "pause" | "resume") {
    if (!evidence) return;
    setBusy(true);
    setError("");
    try {
      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          agent: evidence.agent_id, operation, ...(operation === "pause" ? { reason } : {}),
        }),
      });
      if (!response.ok) throw new Error((await response.json()).error || "Could not update the agent.");
      setEvidence(await readAgent(evidence.agent_id));
      setReason("");
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return <section className="card ops-table-card" aria-label="Agent incident controls">
    <div className="card-head"><h2 className="card-title">Agent incident controls</h2></div>
    <div className="agent-incident-body">
      <form onSubmit={(event) => { event.preventDefault(); void inspect(); }}>
        <label>Agent ID<input required value={agent} onChange={event => setAgent(event.target.value)} maxLength={128} /></label>
        <button className="ghost-btn" disabled={busy}>Inspect agent</button>
      </form>
      {error && <p className="ops-error" role="alert">{error}</p>}
      {evidence && <>
        <div className="agent-incident-heading">
          <h3>{evidence.agent_id}</h3>
          <span className="ops-state">{evidence.paused ? "Paused" : "Active"}</span>
          <a className="onb-link" href={`${endpoint}?agent=${encodeURIComponent(evidence.agent_id)}&download=1`}>Export incident evidence</a>
        </div>
        {evidence.paused ? <div>
          <button className="ghost-btn" disabled={busy} onClick={() => void change("resume")}>Resume agent</button>
          <p className="card-meta">Revoked sessions still require a separate restoration.</p>
        </div> : <form onSubmit={(event) => { event.preventDefault(); void change("pause"); }}>
          <label>Pause reason<input required value={reason} maxLength={256} onChange={event => setReason(event.target.value)} /></label>
          <button className="ghost-btn" disabled={busy || !reason.trim()}>Pause agent and revoke sessions</button>
        </form>}
        <div className="agent-incident-details">
          <details open><summary>Document sources</summary>
            <p>{evidence.source_scope.available
              ? (evidence.source_scope.sources.join(", ") || "No source grants") + (evidence.source_scope.truncated ? " (first 100)" : "")
              : "Source scope is unavailable."}</p>
          </details>
          <details open><summary>Revoked sessions ({evidence.revoked_sessions.length})</summary>
            <p>{evidence.revoked_sessions.map(row => row.session_id).join(", ") || "No revoked sessions"}</p>
          </details>
          <details><summary>Recent actions ({evidence.github_actions.length + evidence.business_actions.length})</summary>
            <ul>{[...evidence.github_actions, ...evidence.business_actions].map(row => <li key={row.id}>
              {row.repository ? `${row.repository} #${row.issue}` : row.case_id} · {row.kind} · {row.status}
            </li>)}</ul>
          </details>
          <details><summary>Recent ledger events ({evidence.events.length})</summary>
            <ul>{evidence.events.map(row => <li key={row.event_id}>{row.module} · {row.event_type} · {row.session_id ?? "No session"}</li>)}</ul>
          </details>
          <details><summary>Pause history ({evidence.pauses.length})</summary>
            <ul>{evidence.pauses.map(row => <li key={row.id}>
              {new Date(row.paused_at).toLocaleString()} · {row.paused_by} · {row.reason}
              {row.resumed_by && <span> · Resumed by {row.resumed_by}</span>}
            </li>)}</ul>
          </details>
        </div>
      </>}
    </div>
  </section>;
}
