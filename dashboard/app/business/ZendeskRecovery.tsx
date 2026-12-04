import { useState } from "react";
import { businessRequest, type Save } from "./business-ui";

export function ZendeskRecovery({ id, digest, busy, save }: { id: string; digest: string; busy: boolean; save: Save }) {
  const [reference, setReference] = useState<string | null | undefined>(undefined);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState("");

  async function check() {
    setChecking(true);
    setReference(undefined);
    setError("");
    try {
      const result = await businessRequest<{ reference: string | null }>("/zendesk", { operation: "receipt", id, digest });
      setReference(result.reference);
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setChecking(false);
    }
  }

  return <section className="biz-form biz-confirm" aria-label="Zendesk recovery">
    <h4>Verify Zendesk delivery</h4>
    <p>Check the ticket audit for the exact approved reply.</p>
    <div className="biz-buttons">
      <button className="ghost-btn" disabled={busy || checking} onClick={() => void check()}>
        {checking ? "Checking Zendesk…" : "Check for receipt"}
      </button>
      {reference && <button className="biz-primary" disabled={busy || checking} onClick={() => void save(
        "/zendesk", { operation: "confirm", id, digest }, "Zendesk receipt verified and recorded.",
      )}>Record confirmed reply</button>}
    </div>
    {error && <p className="ops-error" role="alert">{error}</p>}
    {reference === null && <p role="status">Zendesk has no unique matching receipt yet. The decision is still uncertain.</p>}
    {reference && <p role="status">Verified receipt <code>{reference}</code></p>}
  </section>;
}
