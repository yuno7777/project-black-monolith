"use client";

import { useState } from "react";
import type { GitHubPolicy } from "@/lib/github-policy";

const actions = { reply: "Reply", add_label: "Add label", remove_label: "Remove label" } as const;
const outcomes = { allowed: "Allowed", requires_approval: "Requires approval", blocked: "Blocked" } as const;
type Check = {
  operation: "read" | "propose" | "approve";
  action?: keyof typeof actions;
  current: keyof typeof outcomes;
  draft: keyof typeof outcomes;
};
type Published = { revision: number; policy: GitHubPolicy | null; published_by: string | null };
type Preview = { revision: number; checks: Check[] };
const readOnly: GitHubPolicy = { issueReads: true, actions: [], reviewers: [] };

async function request(path: string, body?: object) {
  const response = await fetch(`/api/github/policy${path}`, {
    cache: "no-store",
    ...(body && { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Could not load the GitHub workflow policy.");
  return data;
}

export default function GitHubWorkflowPolicy() {
  const [agent, setAgent] = useState("");
  const [selected, setSelected] = useState("");
  const [published, setPublished] = useState<Published | null>(null);
  const [draft, setDraft] = useState<GitHubPolicy>(readOnly);
  const [reviewers, setReviewers] = useState("");
  const [sample, setSample] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function load() {
    const id = agent.trim();
    setBusy(true);
    setPreview(null);
    setPublished(null);
    setMessage("");
    setError("");
    try {
      const policy: Published = await request(`?agent=${encodeURIComponent(id)}`);
      setSelected(id);
      setPublished(policy);
      setDraft(policy.policy ?? readOnly);
      setReviewers(policy.policy?.reviewers.join("\n") ?? "");
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function submit(operation: "preview" | "publish") {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const policy = { ...draft, reviewers: reviewers.split("\n").map(value => value.trim()).filter(Boolean) };
      if (operation === "preview") {
        setPreview(null);
        setPreview(await request("", { agent: selected, operation, reviewer: sample.trim(), policy }));
      } else if (preview) {
        setPublished(await request("", { agent: selected, operation, expectedRevision: preview.revision, policy }));
        setPreview(null);
        setMessage("Workflow policy published.");
      }
    } catch (failure) {
      setPreview(null);
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return <section className="card workflow-policy" aria-label="GitHub issue management">
    <h3>GitHub issue management</h3>
    <form className="workflow-policy-row" onSubmit={(event) => { event.preventDefault(); void load(); }}>
      <label>GitHub agent ID<input value={agent} onChange={event => {
        setAgent(event.target.value); setPublished(null); setPreview(null);
      }} maxLength={128} required disabled={busy} /></label>
      <button className="ghost-btn" disabled={busy}>Load policy</button>
    </form>
    {error && <p className="ops-error" role="alert">{error}</p>}
    {message && <p role="status">{message}</p>}
    {published && <>
      <p className="card-meta">{published.revision > 0
        ? `${selected} · Revision ${published.revision} · Published by ${published.published_by}`
        : `${selected} · Using deployment defaults`}</p>
      <form onChange={() => setPreview(null)} onSubmit={(event) => { event.preventDefault(); void submit("preview"); }}>
        <fieldset disabled={busy}>
          <legend>Allowed requests</legend>
          <label><input type="checkbox" checked={draft.issueReads}
            onChange={event => setDraft({ ...draft, issueReads: event.target.checked })} />Read issues</label>
          {Object.entries(actions).map(([name, label]) => {
            const kind = name as keyof typeof actions;
            return <label key={kind}><input type="checkbox" checked={draft.actions.includes(kind)}
              onChange={event => setDraft({ ...draft,
                actions: event.target.checked ? [...draft.actions, kind] : draft.actions.filter(action => action !== kind),
              })} />Propose {label.toLowerCase()}</label>;
          })}
        </fieldset>
        <label>Approved reviewer IDs<textarea value={reviewers} maxLength={6500} rows={2} disabled={busy}
          onChange={event => setReviewers(event.target.value)} placeholder="One operator ID per line" /></label>
        <label>Reviewer to test<input value={sample} maxLength={128} disabled={busy} required
          onChange={event => setSample(event.target.value)} /></label>
        <button className="ghost-btn" disabled={busy}>Preview policy</button>
      </form>
      {preview && <div className="workflow-policy-preview">
        <table aria-label="GitHub policy comparison">
          <thead><tr><th scope="col">Sample request</th><th scope="col">Active</th><th scope="col">Draft</th></tr></thead>
          <tbody>{preview.checks.map(check => <tr key={`${check.operation}:${check.action}`}>
            <th scope="row">{check.operation === "read" ? "Read issue" :
              `${check.operation === "propose" ? "Propose" : "Approve"} ${check.action ? actions[check.action].toLowerCase() : ""}`}</th>
            <td>{outcomes[check.current]}</td>
            <td>{outcomes[check.draft]}{check.current !== check.draft ? " (changed)" : ""}</td>
          </tr>)}</tbody>
        </table>
        <button className="ghost-btn" disabled={busy} onClick={() => void submit("publish")}>Publish policy</button>
      </div>}
    </>}
  </section>;
}
