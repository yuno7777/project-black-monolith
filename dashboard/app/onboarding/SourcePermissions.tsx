"use client";

import { useEffect, useState } from "react";

type Grant = { agent: string; source: string };
type Change = Grant & { allowed: boolean; expected_allowed: boolean };

async function loadGrants(): Promise<Grant[]> {
  const response = await fetch("/api/source-access", { cache: "no-store" });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Source permissions unavailable");
  return data.grants;
}

export default function SourcePermissions() {
  const [grants, setGrants] = useState<Grant[]>([]);
  const [staged, setStaged] = useState<Change | null>(null);
  const [message, setMessage] = useState("Loading source permissions…");
  const [busy, setBusy] = useState(true);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    loadGrants().then(data => { setGrants(data); setReady(true); setMessage(""); })
      .catch(error => setMessage(String(error.message))).finally(() => setBusy(false));
  }, []);

  async function preview(grant: Grant, allowed: boolean) {
    setBusy(true);
    setStaged(null);
    setMessage("");
    try {
      const current = await loadGrants();
      const expected_allowed = current.some(row => row.agent === grant.agent && row.source === grant.source);
      setGrants(current);
      setStaged({ ...grant, allowed, expected_allowed });
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function apply(change: Change) {
    setBusy(true);
    setStaged(null);
    setMessage("");
    try {
      const response = await fetch("/api/source-access", {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(change),
      });
      if (!response.ok) throw new Error((await response.json()).error || "Could not update source permissions.");
      setGrants(await loadGrants());
      setMessage(change.allowed ? "Access granted." : "Access revoked.");
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return <section className="card workflow-policy" aria-label="Document source permissions">
    <h3>Internal knowledge lookup</h3>
    <p>Choose which document sources each agent can search.</p>
    {message && <p role="status">{message}</p>}
    {ready && <>
      <form onChange={() => setStaged(null)} onSubmit={event => {
        event.preventDefault();
        const fields = new FormData(event.currentTarget);
        void preview({ agent: String(fields.get("agent")).trim(), source: String(fields.get("source")).trim() },
          fields.get("operation") === "allow");
      }}>
        <fieldset className="workflow-policy-row" disabled={busy}>
          <label>Agent ID<input required name="agent" maxLength={128} pattern={"[A-Za-z0-9][A-Za-z0-9._:\\-]{0,127}"} /></label>
          <label>Source ID<input required name="source" maxLength={128} pattern={"[A-Za-z0-9_.\\-]{1,128}"} /></label>
          <label>Draft access<select name="operation"><option value="allow">Allow</option><option value="block">Block</option></select></label>
          <button className="ghost-btn">Preview source access</button>
        </fieldset>
      </form>
      {staged && <div className="workflow-policy-preview" aria-label="Source access comparison">
        <p>{staged.agent} · {staged.source}</p>
        <p>Active: {staged.expected_allowed ? "Allowed" : "Blocked"} · Draft: {staged.allowed ? "Allowed" : "Blocked"}</p>
        <button className="ghost-btn" disabled={busy || staged.expected_allowed === staged.allowed}
          onClick={() => void apply(staged)}>Apply source change</button>
      </div>}
      {grants.length === 0 && <p>No agents have source access.</p>}
      <ul>{grants.map(grant => <li key={JSON.stringify(grant)}>
        {grant.agent} can search {grant.source}{" "}
        <button className="ghost-btn" disabled={busy} onClick={() => void preview(grant, false)}>Preview revocation</button>
      </li>)}</ul>
    </>}
  </section>;
}
