"use client";

import { useState } from "react";
import "./agent-incidents.css";

const endpoint = "/api/operations/agent-incidents";
type Action = { id: string; kind: string; status: string; repository?: string; issue?: number; case_id?: string };
type Evidence = {
  agent_id: string;
  paused: boolean;
  pauses: Array<{
    id: string; paused_by: string; paused_at: string; reason: string;
    resumed_at: string | null; resumed_by: string | null; recovery_note: string | null;
  }>;
  revoked_sessions: Array<{ session_id: string; retired_at: string | null; retired_by: string | null; retirement_reason: string | null }>;
  workload_sessions: Array<{ session_id: string; active_credentials: number; expires_at: string | null; state: string }>;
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
  const [retiring, setRetiring] = useState("");
  const [retirementReason, setRetirementReason] = useState("");
  const [recoveryNote, setRecoveryNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const activePause = evidence?.pauses.find(pause => !pause.resumed_at);

  async function inspect() {
    setBusy(true);
    setEvidence(null);
    setError("");
    setReason("");
    setRetiring("");
    setRetirementReason("");
    setRecoveryNote("");
    try {
      setEvidence(await readAgent(agent.trim()));
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function change(operation: "pause" | "resume" | "retire_session") {
    if (!evidence) return;
    if (operation === "resume" && !activePause) return;
    setBusy(true);
    setError("");
    try {
      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          agent: evidence.agent_id, operation, ...(operation === "pause" ? { reason } : {}),
          ...(operation === "retire_session" ? { session: retiring, reason: retirementReason } : {}),
          ...(operation === "resume" ? { pauseId: activePause?.id, note: recoveryNote } : {}),
        }),
      });
      if (!response.ok) throw new Error((await response.json()).error || "Could not update the agent.");
      setEvidence(await readAgent(evidence.agent_id));
      setReason("");
      setRetiring("");
      setRetirementReason("");
      setRecoveryNote("");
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
        {activePause ? <section aria-label="Recovery signoff">
          <h4>Recovery signoff</h4>
          <p className="card-meta">Paused by {activePause.paused_by} · {new Date(activePause.paused_at).toLocaleString()}</p>
          <p>{activePause.reason}</p>
          <p className="card-meta">Revoked sessions still require a separate restoration.</p>
          <form onSubmit={(event) => { event.preventDefault(); void change("resume"); }}>
            <label>Recovery note<input required maxLength={512} value={recoveryNote}
              onChange={(event) => setRecoveryNote(event.target.value)} /></label>
            <button className="ghost-btn" disabled={busy || !recoveryNote.trim()}>Sign off and resume</button>
          </form>
        </section> : <form onSubmit={(event) => { event.preventDefault(); void change("pause"); }}>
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
            {evidence.revoked_sessions.length ? <ul>{evidence.revoked_sessions.map(row => <li key={row.session_id}>
              {row.session_id}{row.retired_at && <span> · Retired by {row.retired_by} · {row.retirement_reason}</span>}
            </li>)}</ul> : <p>No revoked sessions</p>}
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
              {row.recovery_note && <p>Recovery signoff · {row.recovery_note}</p>}
            </li>)}</ul>
          </details>
        </div>
        <section aria-label="Workload credentials">
          <h3>Workload credentials</h3>
          {evidence.workload_sessions.length ? <ul>{evidence.workload_sessions.map(session => <li key={session.session_id}>
            {session.session_id} · {session.state} · {session.active_credentials} configured credentials within their validity period
            {session.expires_at && <span> · Last expiry {new Date(session.expires_at).toLocaleString()}</span>}
          </li>)}</ul> : <p>No configured workload sessions</p>}
          {evidence.workload_sessions.some((session) => session.state !== "retired") && <form onSubmit={(event) => {
            event.preventDefault();
            void change("retire_session");
          }}>
            <label>Session to retire<select value={retiring} onChange={(event) => setRetiring(event.target.value)} required>
              <option value="">Choose a session</option>
              {evidence.workload_sessions.filter((session) => session.state !== "retired").map(session =>
                <option key={session.session_id}>{session.session_id}</option>)}
            </select></label>
            <label>Retirement reason<input required maxLength={256} value={retirementReason}
              onChange={(event) => setRetirementReason(event.target.value)} /></label>
            <button className="ghost-btn" disabled={busy || !retiring || !retirementReason.trim()}>Permanently retire session</button>
          </form>}
        </section>
      </>}
    </div>
  </section>;
}
