"use client";

import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";
import type { SetupSession } from "@/lib/onboarding-session";
import { investigationForSession, isSetupId } from "@/lib/session-links";
import { MODULE_LABELS } from "@/lib/types";
import "./session-setup.css";

type Target = Pick<SetupSession, "agent_id" | "session_id">;

function newSessionId() {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  return `setup-${Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("")}`;
}

export default function FirstSession({
  copied, copy,
}: {
  copied: string | null;
  copy: (text: string, key: string) => Promise<void>;
}) {
  const [agent, setAgent] = useState("");
  const [session, setSession] = useState("");
  const [target, setTarget] = useState<Target | null>(null);
  const [report, setReport] = useState<SetupSession | null>(null);
  const [formError, setFormError] = useState("");
  const [checkError, setCheckError] = useState("");
  const [revision, setRevision] = useState(0);

  function track(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const agentId = agent.trim();
    const existingSession = session.trim();
    if (!isSetupId(agentId) || (existingSession && !isSetupId(existingSession))) {
      setFormError("Start each ID with a letter or number. Use letters, numbers, dots, underscores, colons, or hyphens.");
      return;
    }
    const sessionId = existingSession || newSessionId();
    setSession(sessionId);
    setFormError("");
    setCheckError("");
    setReport(null);
    setTarget({ agent_id: agentId, session_id: sessionId });
  }

  useEffect(() => {
    if (!target) return;
    const controller = new AbortController();
    const params = new URLSearchParams(target);
    let timer: ReturnType<typeof setTimeout> | undefined;
    let stream: EventSource | undefined;
    let connected = false;
    let checking = false;
    let dirty = false;
    let lastSnapshot = 0;
    function cancelScheduledCheck() {
      clearTimeout(timer);
      timer = undefined;
    }
    function schedule(delay = 200) {
      if (document.hidden || timer !== undefined) return;
      timer = setTimeout(() => {
        timer = undefined;
        void check();
      }, delay);
    }
    async function check() {
      if (checking) {
        dirty = true;
        return;
      }
      checking = true;
      try {
        const reply = await fetch(`/api/onboarding/session?${params}`, {
          cache: "no-store", signal: controller.signal,
        });
        if (!reply.ok) throw new Error("Session check failed");
        const next: SetupSession = await reply.json();
        if (controller.signal.aborted) return;
        lastSnapshot = Date.now();
        setReport(next);
        setCheckError("");
      } catch {
        if (controller.signal.aborted) return;
        setReport(null);
        setCheckError("Session verification could not reach the ledger. Retry the check.");
      } finally {
        checking = false;
        if (dirty && !controller.signal.aborted) {
          dirty = false;
          schedule();
        }
      }
    }
    function visibilityChanged() {
      stream?.close();
      connected = false;
      cancelScheduledCheck();
      if (document.hidden) return;
      schedule(1000);
      if (typeof EventSource === "undefined") return;
      stream = new EventSource(`/api/events?${params}`);
      stream.onopen = () => {
        connected = true;
        cancelScheduledCheck();
        schedule();
      };
      stream.onmessage = () => schedule();
      stream.onerror = () => { connected = false; };
    }
    visibilityChanged();
    document.addEventListener("visibilitychange", visibilityChanged);
    const fallback = setInterval(() => {
      // The transport can stay open while its database listener reconnects.
      if (!connected || Date.now() - lastSnapshot >= 55_000) schedule();
    }, 30_000);
    return () => {
      controller.abort();
      stream?.close();
      cancelScheduledCheck();
      clearInterval(fallback);
      document.removeEventListener("visibilitychange", visibilityChanged);
    };
  }, [target, revision]);

  const reported = report?.modules.filter((layer) => layer.protected_events > 0).length ?? 0;
  const command = target && `./monolith wrap --claude --agent-id ${target.agent_id} --session-id ${target.session_id}`;

  return (
    <section className="card onb-card onb-track" aria-labelledby="first-session-title">
      <div className="card-head"><h2 id="first-session-title" className="card-title">Verify a protected session</h2></div>
      <form className="onb-track-form" onSubmit={track}>
        <label>Agent ID<input required maxLength={128} value={agent} onChange={(event) => setAgent(event.target.value)} /></label>
        <label>Session ID<input maxLength={128} value={session} onChange={(event) => setSession(event.target.value)} placeholder="Create one when empty" /></label>
        <button className="ghost-btn" type="submit">Track session</button>
      </form>
      {formError && <p className="ops-error" role="alert">{formError}</p>}
      {target && command && <>
        <p className="onb-note">Run this from the repository root after <code>./monolith doctor</code>. Use the matching workload credential if your deployment requires one.</p>
        <div className="onb-cmd-row">
          <code className="onb-cmd">{command}</code>
          <button className="ghost-btn" onClick={() => void copy(command, "session-command")}>
            {copied === "session-command" ? "Copied" : "Copy command"}
          </button>
        </div>
        <div className="onb-track-result">
          <strong role="status">{checkError ? "Check unavailable" : !report ? "Checking the ledger…"
            : reported === report.modules.length ? "All three layers verified"
              : reported === 0 ? "Waiting for a protected event" : `${reported} of ${report.modules.length} layers verified`}</strong>
          <button className="ghost-btn" onClick={() => setRevision((value) => value + 1)}>Check now</button>
        </div>
        {checkError && <p className="ops-error" role="alert">{checkError}</p>}
        {report && <>
          <ul className="onb-track-layers">
            {report.modules.map((layer) => <li key={layer.module}>
              <strong>{MODULE_LABELS[layer.module]}</strong>
              <span>{layer.protected_events > 0
                ? `${layer.protected_events} protected event${layer.protected_events === 1 ? "" : "s"}`
                : layer.events > 0 ? "No protected events yet" : "Waiting for events"}</span>
            </li>)}
          </ul>
          {report.modules.some((layer) => layer.events > 0) && (
            <Link className="onb-link" href={investigationForSession(report.session_id, report.agent_id)}>Open session timeline</Link>
          )}
        </>}
      </>}
    </section>
  );
}
