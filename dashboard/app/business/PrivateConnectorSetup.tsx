import { useState } from "react";
import { businessRequest } from "./business-ui";

export function PrivateConnectorSetup() {
  const [checking, setChecking] = useState(false);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState("");

  async function check() {
    setChecking(true);
    setReady(false);
    setError("");
    try {
      await businessRequest("/private-connector", { operation: "check" });
      setReady(true);
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setChecking(false);
    }
  }

  return <section className="biz-panel">
    <h2>Check private connector</h2>
    <p>Verify the configured connection, tenant, and receipt protocol without sending an action.</p>
    <button className="ghost-btn" disabled={checking} onClick={() => void check()}>
      {checking ? "Checking connection…" : "Check connection"}
    </button>
    {ready && <p role="status">Private connector is ready for this tenant.</p>}
    {error && <p className="ops-error" role="alert">{error}</p>}
  </section>;
}
