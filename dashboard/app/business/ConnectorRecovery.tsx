import { useState } from "react";
import { businessRequest, type Save } from "./business-ui";

export function ConnectorRecovery({ id, digest, busy, save, privateConnector = false }: {
  id: string; digest: string; busy: boolean; save: Save; privateConnector?: boolean;
}) {
  const [reference, setReference] = useState<string | null | undefined>(undefined);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState("");
  const provider = privateConnector ? "Private connector" : "Zendesk";
  const path = privateConnector ? "/private-connector" : "/zendesk";

  async function check() {
    setChecking(true);
    setReference(undefined);
    setError("");
    try {
      const result = await businessRequest<{ reference: string | null }>(path, { operation: "receipt", id, digest });
      setReference(result.reference);
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setChecking(false);
    }
  }

  return <section className="biz-form biz-confirm" aria-label={`${provider} recovery`}>
    <h4>Verify {privateConnector ? "private connector" : "Zendesk"} delivery</h4>
    <p>{privateConnector ? "Check for a receipt for the exact approved action." : "Check the ticket audit for the exact approved reply."}</p>
    <div className="biz-buttons">
      <button className="ghost-btn" disabled={busy || checking} onClick={() => void check()}>
        {checking ? "Checking for a receipt…" : "Check for receipt"}
      </button>
      {reference && <button className="biz-primary" disabled={busy || checking} onClick={() => void save(
        path, { operation: "confirm", id, digest }, `${provider} receipt verified and recorded.`,
      )}>{privateConnector ? "Record confirmed action" : "Record confirmed reply"}</button>}
    </div>
    {error && <p className="ops-error" role="alert">{error}</p>}
    {reference === null && <p role="status">{provider} has no unique matching receipt yet. The decision is still uncertain.</p>}
    {reference && <p role="status">Verified receipt <code>{reference}</code></p>}
  </section>;
}
