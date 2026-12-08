"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import type { UnifiedDecision } from "@/lib/unified-review";
import OperatorBadge from "../components/OperatorBadge";
import { Rail } from "../components/Sidebar";
import ThemeToggle from "../components/ThemeToggle";
import { actionNames } from "../business/business-ui";
import { Pager } from "../business/CaseInbox";
import "../business/business.css";

type PageResult = { decisions: UnifiedDecision[]; next: string | null };
const labels: Record<string, string> = {
  pending: "Awaiting review", uncertain: "Needs receipt verification", all: "All decisions",
  succeeded: "Confirmed", denied: "Denied", failed: "Failed", expired: "Expired", revoked: "Revoked",
  changes_requested: "Changes requested", stale: "Stale", dispatching: "Dispatching", reconciled: "Reconciled",
};
const names: Record<string, string> = { ...actionNames, reply: "Reply", add_label: "Add label", remove_label: "Remove label" };
const identifierPattern = String.raw`[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}`;

function ReviewPage() {
  const filters = useSearchParams();
  const [cursors, setCursors] = useState<string[]>([]);
  const [revision, setRevision] = useState(0);
  const query = new URLSearchParams(filters.toString());
  const cursor = cursors.at(-1);
  if (cursor) query.set("before", cursor);
  const path = `/api/review?${query}`;
  const key = `${revision}|${path}`;
  const [result, setResult] = useState<{ key: string; page?: PageResult; error?: string }>();
  const current = result?.key === key ? result : undefined;

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch(path, { cache: "no-store", signal: controller.signal });
        const body = await response.json();
        if (!response.ok) throw new Error(body.error || "Could not load the review queue.");
        if (!controller.signal.aborted) setResult({ key, page: body as PageResult });
      } catch (failure) {
        if (!controller.signal.aborted) setResult({ key, error: (failure as Error).message });
      }
    }
    void load();
    return () => controller.abort();
  }, [key, path]);

  return <div className="frame"><div className="app two-col"><Rail />
    <main className="main operations-page biz-page">
      <div className="topbar"><h1>Review queue</h1><div className="topbar-right">
        <button className="ghost-btn" onClick={() => setRevision(value => value + 1)}>Refresh</button>
        <OperatorBadge /><ThemeToggle />
      </div></div>
      <div className="content-scroll operations-scroll biz-content">
        <form className="biz-panel biz-grid" onSubmit={(event) => {
          event.preventDefault();
          const fields = new FormData(event.currentTarget);
          const submitted = new URLSearchParams();
          for (const [name, value] of fields) {
            if (typeof value === "string" && value.trim()) submitted.set(name, value.trim());
          }
          setCursors([]);
          window.history.replaceState(null, "", `/review?${submitted}`);
          setRevision(value => value + 1);
        }}>
          <label>Workflow<select name="provider" defaultValue={filters.get("provider") ?? "all"}>
            <option value="all">All workflows</option><option value="github">GitHub</option><option value="business">Business</option>
          </select></label>
          <label>Outcome<select name="status" defaultValue={filters.get("status") ?? "pending"}>
            {Object.entries(labels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select></label>
          <label>Agent ID<input name="agent" maxLength={128} pattern={identifierPattern} defaultValue={filters.get("agent") ?? ""} /></label>
          <label>Reviewer team (business)<input name="team" maxLength={128} pattern={identifierPattern} defaultValue={filters.get("team") ?? ""} /></label>
          <label>Case ID (business)<input name="case" maxLength={128} pattern={identifierPattern} defaultValue={filters.get("case") ?? ""} /></label>
          <label>Deadline<select name="deadline" defaultValue={filters.get("deadline") ?? "all"}>
            <option value="all">Any deadline</option><option value="soon">Due within 5 minutes</option>
          </select></label>
          <div className="biz-buttons"><button className="ghost-btn">Apply filters</button></div>
        </form>
        {!current && <p role="status">Loading review queue…</p>}
        {current?.error && <p role="alert" className="ops-error">{current.error}</p>}
        {current?.page && <section className="biz-form" aria-label="Decisions">
          <p role="status">{current.page.decisions.length} decisions on this page</p>
          {current.page.decisions.length === 0 && <p className="biz-empty">No decisions match these filters.</p>}
          {current.page.decisions.map(item => <article className="biz-panel" key={`${item.provider}:${item.id}`}>
            <div className="biz-heading"><h2 className="biz-case-id">{names[item.kind] ?? item.kind} · {item.title}</h2>
              <span className="ops-state">{labels[item.status] ?? item.status}</span></div>
            <p>{item.provider === "github" ? "GitHub" : "Business"} · {item.agent_id}{item.team && ` · ${item.team}`}</p>
            {item.status === "pending" && <p>Review by <time dateTime={item.expires_at}>{new Date(item.expires_at).toLocaleString()}</time></p>}
            <Link className="onb-link" aria-label={`Open exact decision for ${item.title}`}
              href={`${item.provider === "github" ? "/triage" : "/business"}?id=${encodeURIComponent(item.id)}`}>
              Open exact decision
            </Link>
          </article>)}
          <Pager cursors={cursors} next={current.page.next} setCursors={setCursors} disabled={false} />
        </section>}
      </div>
    </main>
  </div></div>;
}

export default function Page() {
  return <Suspense fallback={null}><ReviewPage /></Suspense>;
}
