"use client";

import { useEffect, useState } from "react";
import "./agent-incidents.css";

const endpoint = "/api/operations/agent-incidents";
type Action = { id: string; kind: string; status: string; repository?: string; issue?: number; case_id?: string };
type Evidence = {
  agent_id: string;
  paused: boolean;
  pauses: Array<{
    id: string; paused_by: string; paused_at: string; reason: string;
    resumed_at: string | null; resumed_by: string | null; recovery_note: string | null;
    owner: string; owner_revision: number;
  }>;
  eligible_owners: string[];
  handoffs: Array<{
    pause_id: string; revision: number; from_actor: string; to_actor: string;
    changed_by: string; changed_at: string; reason: string;
  }>;
  revoked_sessions: Array<{ session_id: string; retired_at: string | null; retired_by: string | null; retirement_reason: string | null }>;
  workload_sessions: Array<{ session_id: string; active_credentials: number; expires_at: string | null; state: string }>;
  source_scope: { available: false } | { available: true; sources: string[]; truncated: boolean };
  github_actions: Action[];
  business_actions: Action[];
  events: Array<{ event_id: string; module: string; event_type: string; session_id: string | null }>;
};
type Assignments = { incidents: Array<{ agent_id: string; paused_at: string }>; truncated: boolean };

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
  const [nextOwner, setNextOwner] = useState("");
  const [handoffReason, setHandoffReason] = useState("");
  const [assigned, setAssigned] = useState<Assignments | null | false>(null);
  const [assignmentVersion, setAssignmentVersion] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const activePause = evidence?.pauses.find(pause => !pause.resumed_at);
  const otherOwners = evidence?.eligible_owners.filter(owner => owner !== activePause?.owner);

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch(`${endpoint}?view=assigned`, { cache: "no-store", signal: controller.signal });
        if (!response.ok) throw new Error("Could not load assigned incidents.");
        const result: Assignments = await response.json();
        if (!controller.signal.aborted) setAssigned(result);
      } catch {
        if (!controller.signal.aborted) setAssigned(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [assignmentVersion]);

  async function inspect(agentId: string) {
    setAgent(agentId);
    setBusy(true);
    setEvidence(null);
    setError("");
    setReason("");
    setRetiring("");
    setRetirementReason("");
    setRecoveryNote("");
    setNextOwner("");
    setHandoffReason("");
    try {
      setEvidence(await readAgent(agentId.trim()));
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function change(operation: "pause" | "resume" | "retire_session" | "handoff") {
    if (!evidence) return;
    if ((operation === "resume" || operation === "handoff") && !activePause) return;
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
          ...(operation === "handoff" ? {
            pauseId: activePause?.id, revision: activePause?.owner_revision, owner: nextOwner, reason: handoffReason,
          } : {}),
        }),
      });
      if (!response.ok) throw new Error((await response.json()).error || "Could not update the agent.");
      if (operation !== "retire_session") setAssignmentVersion(version => version + 1);
      setEvidence(await readAgent(evidence.agent_id));
      setReason("");
      setRetiring("");
      setRetirementReason("");
      setRecoveryNote("");
      setNextOwner("");
      setHandoffReason("");
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return <section className="card ops-table-card" aria-label="Agent incident controls">
    <div className="card-head"><h2 className="card-title">Agent incident controls</h2></div>
    <div className="agent-incident-body">
      <section aria-label="Incidents assigned to you">
        <div className="agent-incident-heading">
          <h3>Incidents assigned to you</h3>
          <button className="ghost-btn" type="button" onClick={() => setAssignmentVersion(version => version + 1)}>
            Refresh assignments
          </button>
        </div>
        <div aria-live="polite">
          {assigned === null && <p>Loading assigned incidents…</p>}
          {assigned === false && <p>Could not load assigned incidents.</p>}
          {assigned && (assigned.incidents.length ? <ul>{assigned.incidents.map(row => <li key={row.agent_id}>
            <button className="ghost-btn" type="button" disabled={busy} onClick={() => void inspect(row.agent_id)}>{row.agent_id}</button>
            {" · "}{new Date(row.paused_at).toLocaleString()}
          </li>)}</ul> : <p>No active incidents assigned to you.</p>)}
          {assigned && assigned.truncated && <p>Showing the 25 most recent assignments.</p>}
        </div>
      </section>
      <form onSubmit={(event) => { event.preventDefault(); void inspect(agent); }}>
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
        {activePause ? <>
        <section aria-label="Incident ownership">
          <h4>Incident ownership</h4>
          <p>Current owner {activePause.owner}</p>
          {!!otherOwners?.length && <form onSubmit={(event) => { event.preventDefault(); void change("handoff"); }}>
            <label>Next owner<select required value={nextOwner} onChange={(event) => setNextOwner(event.target.value)}>
              <option value="">Choose an administrator</option>
              {otherOwners.map(owner => <option key={owner}>{owner}</option>)}
            </select></label>
            <label>Handoff reason<input required maxLength={512} value={handoffReason}
              onChange={(event) => setHandoffReason(event.target.value)} /></label>
            <button className="ghost-btn" disabled={busy || !nextOwner || !handoffReason.trim()}>Hand off incident</button>
          </form>}
        </section>
        <section aria-label="Recovery signoff">
          <h4>Recovery signoff</h4>
          <p className="card-meta">Paused by {activePause.paused_by} · {new Date(activePause.paused_at).toLocaleString()}</p>
          <p>{activePause.reason}</p>
          <p className="card-meta">Revoked sessions still require a separate restoration.</p>
          <form onSubmit={(event) => { event.preventDefault(); void change("resume"); }}>
            <label>Recovery note<input required maxLength={512} value={recoveryNote}
              onChange={(event) => setRecoveryNote(event.target.value)} /></label>
            <button className="ghost-btn" disabled={busy || !recoveryNote.trim()}>Sign off and resume</button>
          </form>
        </section></> : <form onSubmit={(event) => { event.preventDefault(); void change("pause"); }}>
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
          <details><summary>Recent handoffs ({evidence.handoffs.length})</summary>
            {evidence.handoffs.length ? <ul>{evidence.handoffs.map(row => <li key={`${row.pause_id}-${row.revision}`}>
              {row.from_actor} → {row.to_actor} · {row.changed_by} · {new Date(row.changed_at).toLocaleString()}
              <p>{row.reason}</p>
            </li>)}</ul> : <p>No handoffs recorded</p>}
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
