"use client";

import { useEffect, useState } from "react";

type Scope = { agent: string; source: string };
type Grant = Scope & { expires_at?: number };
type Change = Scope & {
  allowed: boolean; expected_allowed: boolean; expires_at: number | null; expected_expires_at: number | null;
};

function accessLabel(allowed: boolean, expiresAt: number | null) {
  if (!allowed) return "Blocked";
  return expiresAt === null ? "Allowed indefinitely" : `Allowed until ${new Date(expiresAt * 1000).toLocaleString()}`;
}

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

  async function preview({ agent, source }: Scope, allowed: boolean, expiresAt: number | null = null) {
    setBusy(true);
    setStaged(null);
    setMessage("");
    try {
      const current = await loadGrants();
      const previous = current.find(row => row.agent === agent && row.source === source);
      setGrants(current);
      setStaged({ agent, source, allowed, expires_at: expiresAt,
        expected_allowed: Boolean(previous), expected_expires_at: previous?.expires_at ?? null });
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
        const allowed = fields.get("operation") === "allow";
        const expiry = String(fields.get("expiry") ?? "");
        const expiresAt = allowed && expiry ? Math.floor(Date.parse(expiry) / 1000) : null;
        if (expiresAt !== null && (!Number.isSafeInteger(expiresAt) || expiresAt * 1000 <= Date.now())) {
          setMessage("Choose an expiration time in the future.");
          return;
        }
        void preview({ agent: String(fields.get("agent")).trim(), source: String(fields.get("source")).trim() },
          allowed, expiresAt);
      }}>
        <fieldset className="workflow-policy-row" disabled={busy}>
          <label>Agent ID<input required name="agent" maxLength={128} pattern={"[A-Za-z0-9][A-Za-z0-9._:\\-]{0,127}"} /></label>
          <label>Source ID<input required name="source" maxLength={128} pattern={"[A-Za-z0-9_.\\-]{1,128}"} /></label>
          <label>Draft access<select name="operation"><option value="allow">Allow</option><option value="block">Block</option></select></label>
          <label>Grant expires (optional)<input name="expiry" type="datetime-local" /></label>
          <button className="ghost-btn">Preview source access</button>
        </fieldset>
      </form>
      {staged && <div className="workflow-policy-preview" aria-label="Source access comparison">
        <p>{staged.agent} · {staged.source}</p>
        <p>Active: {accessLabel(staged.expected_allowed, staged.expected_expires_at)} · Draft: {accessLabel(staged.allowed, staged.expires_at)}</p>
        <button className="ghost-btn" disabled={busy || (staged.expected_allowed === staged.allowed && staged.expected_expires_at === staged.expires_at)}
          onClick={() => void apply(staged)}>Apply source change</button>
      </div>}
      {grants.length === 0 && <p>No agents have source access.</p>}
      <ul>{grants.map(grant => <li key={JSON.stringify(grant)}>
        {grant.agent} can search {grant.source}{grant.expires_at !== undefined &&
          ` until ${new Date(grant.expires_at * 1000).toLocaleString()}`}{" "}
        <button className="ghost-btn" disabled={busy} onClick={() => void preview(grant, false)}>Preview revocation</button>
      </li>)}</ul>
    </>}
  </section>;
}
