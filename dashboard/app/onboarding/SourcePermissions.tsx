"use client";

import { useEffect, useState } from "react";

type Grant = { agent: string; source: string };

export default function SourcePermissions() {
  const [grants, setGrants] = useState<Grant[]>([]);
  const [message, setMessage] = useState("Loading source permissions…");
  const [busy, setBusy] = useState(true);
  const [ready, setReady] = useState(false);

  async function refresh() {
    const response = await fetch("/api/source-access", { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Source permissions unavailable");
    setGrants(data.grants);
    setReady(true);
    setMessage("");
  }

  useEffect(() => {
    refresh().catch(error => setMessage(String(error.message))).finally(() => setBusy(false));
  }, []);

  async function update(grant: Grant, allowed: boolean) {
    setBusy(true);
    try {
      const response = await fetch("/api/source-access", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ ...grant, allowed }),
      });
      if (!response.ok) throw new Error("Could not update source permissions");
      await refresh();
      setMessage(allowed ? "Access granted." : "Access revoked.");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not refresh permissions");
    } finally {
      setBusy(false);
    }
  }

  return <section className="ops-panel" aria-label="Document source permissions">
    <h2>Document source permissions</h2>
    <p>Choose which document sources each agent can search.</p>
    <p role="status">{message}</p>
    {ready && <>
      <form onSubmit={event => {
        event.preventDefault();
        const fields = new FormData(event.currentTarget);
        void update({ agent: String(fields.get("agent")), source: String(fields.get("source")) }, true);
      }}>
        <label>Agent ID <input required name="agent" maxLength={128} /></label>
        <label>Source ID <input required name="source" maxLength={128} /></label>
        <button disabled={busy}>Grant access</button>
      </form>
      {grants.length === 0 && <p>No agents have source access.</p>}
      <ul>{grants.map(grant => <li key={JSON.stringify(grant)}>
        {grant.agent} can search {grant.source}{" "}
        <button disabled={busy} onClick={() => void update(grant, false)}>Revoke access</button>
      </li>)}</ul>
    </>}
  </section>;
}
