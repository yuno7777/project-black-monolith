"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";
import { isGitHubReviewQueue, type GitHubReviewQueue } from "@/lib/github-review-queue";
import OperatorBadge from "../components/OperatorBadge";
import { Rail } from "../components/Sidebar";
import ThemeToggle from "../components/ThemeToggle";
import "./triage.css";

type Action = {
  id: string;
  repository: string;
  issue: number;
  agent_id: string;
  session_id: string;
  kind: "reply" | "add_label" | "remove_label";
  value: string;
  digest: string;
  status: string;
  reviewer: string | null;
  reviewed_at: string | null;
  expires_at: string;
  github_status: number | null;
  github_comment_id: string | null;
  session_revoked_at: string | null;
  can_reconcile: boolean;
  reconciliation_outcome: "applied" | "not_applied" | null;
  reconciliation_note: string | null;
  reconciled_by: string | null;
  reconciled_at: string | null;
  blocked_by_workflow_policy?: boolean;
};

type Decision = { decision: "approve" | "deny" | "revoke_session" } |
  { decision: "reconcile"; outcome: "applied" | "not_applied"; note: string };

const labels = { reply: "Reply", add_label: "Add label", remove_label: "Remove label" };

async function listActions(queue: GitHubReviewQueue, before?: string, signal?: AbortSignal, id?: string) {
  const query = new URLSearchParams({ queue });
  if (before) query.set("before", before);
  if (id) query.set("id", id);
  const response = await fetch(`/api/github/triage?${query}`, { cache: "no-store", signal });
  if (!response.ok) throw new Error("Could not load GitHub approvals.");
  return response.json() as Promise<{ actions: Action[]; can_review: boolean; next: string | null }>;
}

function TriagePage({ focusedId }: { focusedId: string }) {
  const [actions, setActions] = useState<Action[]>([]);
  const [canReview, setCanReview] = useState(false);
  const [next, setNext] = useState<string | null>(null);
  const [queue, setQueue] = useState<GitHubReviewQueue>("all");
  const [cursors, setCursors] = useState<string[]>([]);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const content = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    listActions("all", undefined, controller.signal, focusedId).then((data) => {
      if (controller.signal.aborted) return;
      setActions(data.actions);
      setCanReview(data.can_review);
      setNext(data.next);
    }).catch(() => {
      if (!controller.signal.aborted) setError("Could not load GitHub approvals.");
    }).finally(() => {
      if (!controller.signal.aborted) setBusy(false);
    });
    return () => controller.abort();
  }, [focusedId]);

  async function load(targetQueue: GitHubReviewQueue, targetCursors: string[], changePage = false) {
    setBusy(true);
    setError("");
    try {
      const data = await listActions(targetQueue, targetCursors.at(-1), undefined, focusedId);
      setActions(data.actions);
      setCanReview(data.can_review);
      setNext(data.next);
      setQueue(targetQueue);
      setCursors(targetCursors);
      if (changePage) content.current?.scrollTo({ top: 0 });
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function review(action: Action, decision: Decision) {
    setBusy(true);
    setError("");
    try {
      const response = await fetch(`/api/github/triage/${action.id}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...decision, digest: action.digest }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Could not record this decision.");
      setActions((current) => current.map((item) => {
        if (decision.decision === "revoke_session") {
          return item.agent_id === action.agent_id && item.session_id === action.session_id
            ? { ...item, session_revoked_at: data.session.revoked_at } : item;
        }
        return item.id === action.id ? {
          ...item, ...data.action,
          can_reconcile: !data.action.reconciliation_outcome && data.action.status === "uncertain",
        } : item;
      }));
      if (queue !== "all") await load(queue, cursors);
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="frame">
      <div className="app two-col">
        <Rail />
        <main className="main operations-page">
          <div className="topbar">
            <h1>GitHub approvals</h1>
            <div className="topbar-right">
              <button className="ghost-btn" disabled={busy} onClick={() => void load(queue, cursors)}>Refresh</button>
              <OperatorBadge />
              <ThemeToggle />
            </div>
          </div>
          <div className="content-scroll operations-scroll" aria-busy={busy} ref={content}>
            <div className="triage-queue-controls">
              {focusedId ? <Link className="onb-link" href="/triage">All GitHub approvals</Link> : <label>Review queue
                <select value={queue} disabled={busy} onChange={(event) => {
                  const value = event.target.value;
                  if (isGitHubReviewQueue(value)) void load(value, [], true);
                }}>
                  <option value="all">All actions</option>
                  <option value="pending">Ready to review</option>
                  <option value="verification">Needs verification</option>
                </select>
              </label>}
              <span role="status">Page {cursors.length + 1} · {actions.length} {actions.length === 1 ? "action" : "actions"}</span>
            </div>
            {error ? <p className="ops-error" role="alert">{error}</p> : null}
            {!busy && !error && actions.length === 0 ? <p>No GitHub actions on this page.</p> : null}
            {actions.map((action) => (
              <article className="card ops-table-card" key={action.id}>
                <div className="card-head">
                  <h2 className="card-title">{labels[action.kind]} · {action.repository} #{action.issue}</h2>
                  <span className="ops-state">{action.reconciliation_outcome ? "reconciled" : action.status}</span>
                </div>
                <div style={{ padding: "16px" }}>
                  <p className="card-meta">Action ID <code>{action.id}</code></p>
                  <p className="card-meta">Agent {action.agent_id} · Session {action.session_id}</p>
                  <div className="triage-links">
                    <a href={`https://github.com/${action.repository.split("/").map(encodeURIComponent).join("/")}/issues/${action.issue}`}
                      target="_blank" rel="noreferrer">Open GitHub issue</a>
                    <a href={`/api/github/triage/${encodeURIComponent(action.id)}`} download>Download decision evidence</a>
                  </div>
                  <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", marginBlock: "12px" }}>{action.value}</pre>
                  {action.reviewer ? <p className="card-meta">Reviewed by {action.reviewer} · {action.reviewed_at}</p> : null}
                  {action.github_status ? <p className="card-meta">GitHub HTTP {action.github_status}{action.github_comment_id ? ` · Comment ${action.github_comment_id}` : ""}</p> : null}
                  {action.status === "pending" ? <p className="card-meta">Expires {action.expires_at}</p> : null}
                  {action.blocked_by_workflow_policy && <p className="card-meta">The workflow policy blocked dispatch.</p>}
                  {action.session_revoked_at ? <p className="card-meta">Session revoked {action.session_revoked_at}</p> : null}
                  {action.reconciliation_outcome ? <dl className="card-meta">
                    <dt>{action.reconciliation_outcome === "applied" ? "Reviewer verified the change was applied" : "Reviewer verified the change was not applied"}</dt>
                    <dd>{action.reconciled_by} · {action.reconciled_at}</dd>
                    <dd>{action.reconciliation_note}</dd>
                  </dl> : null}
                  {canReview && action.can_reconcile && !action.reconciliation_outcome ? (
                    <details>
                      <summary>Record GitHub verification</summary>
                      <form className="triage-reconcile" onSubmit={(event) => {
                        event.preventDefault();
                        const form = new FormData(event.currentTarget);
                        const outcome = form.get("outcome");
                        if (outcome === "applied" || outcome === "not_applied") {
                          void review(action, { decision: "reconcile", outcome, note: String(form.get("note")) });
                        }
                      }}>
                        <label>Observed outcome<select name="outcome" required defaultValue="">
                          <option value="" disabled>Choose outcome</option>
                          <option value="applied">Verified that the change was applied</option>
                          <option value="not_applied">Verified that the change was not applied</option>
                        </select></label>
                        <label>Verification note<textarea name="note" maxLength={500} required
                          placeholder="Include the comment or timeline reference you checked." /></label>
                        <button className="ghost-btn" disabled={busy}>Save verification</button>
                      </form>
                    </details>
                  ) : null}
                  {canReview ? (
                    <div className="topbar-right" style={{ justifyContent: "flex-start", marginTop: "12px" }}>
                      {action.status === "pending" && !action.session_revoked_at ? (
                        <>
                          <button className="ghost-btn" disabled={busy} onClick={() => void review(action, { decision: "approve" })}>Approve and send</button>
                          <button className="ghost-btn" disabled={busy} onClick={() => void review(action, { decision: "deny" })}>Deny</button>
                        </>
                      ) : null}
                      {!action.session_revoked_at ? <button className="ghost-btn" disabled={busy} onClick={() => void review(action, { decision: "revoke_session" })}>Revoke session</button> : null}
                    </div>
                  ) : null}
                </div>
              </article>
            ))}
            {(cursors.length > 0 || next) && (
              <nav className="triage-queue-controls" aria-label="GitHub approval pages">
                <button className="ghost-btn" disabled={busy || cursors.length === 0}
                  onClick={() => void load(queue, cursors.slice(0, -1), true)}>Previous page</button>
                <button className="ghost-btn" disabled={busy || !next}
                  onClick={() => { if (next) void load(queue, [...cursors, next], true); }}>Next page</button>
              </nav>
            )}
          </div>
        </main>
      </div>
    </div>
  );
}

function FocusedTriage() {
  const id = useSearchParams().get("id") ?? "";
  return <TriagePage key={id} focusedId={id} />;
}

export default function Page() {
  return <Suspense fallback={null}><FocusedTriage /></Suspense>;
}
