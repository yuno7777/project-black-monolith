import { useState } from "react";
import { businessRequest } from "./business-ui";

type Ticket = { sandbox: string; ticket: string; recipient: string };
type Preview = { ok: boolean; reason: string; reviewerTeam?: string };

export function ZendeskSetup({ openAgents }: { openAgents: (recipient: string) => void }) {
  const [ticket, setTicket] = useState("");
  const [reply, setReply] = useState("");
  const [checked, setChecked] = useState<Ticket | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");

  return <>
    <form className="biz-panel biz-form" onSubmit={async (event) => {
      event.preventDefault();
      setWorking(true);
      setError("");
      setChecked(null);
      setPreview(null);
      try {
        setChecked(await businessRequest<Ticket>("/zendesk", { operation: "check", ticket: ticket.trim() }));
      } catch (failure) {
        setError((failure as Error).message);
      } finally {
        setWorking(false);
      }
    }}>
      <h2>Check Zendesk access</h2>
      <p>Use a synthetic ticket from the sandbox allowlist. Monolith checks it through the connector configured for this tenant.</p>
      <label>Zendesk ticket ID<input value={ticket} onChange={(event) => {
        setTicket(event.target.value); setChecked(null); setPreview(null); setError("");
      }} required inputMode="numeric" pattern="[1-9][0-9]{0,17}" disabled={working} /></label>
      <div><button className="biz-primary" disabled={working}>Check ticket</button></div>
      {checked && <p role="status">Connected to {checked.sandbox}. Ticket {checked.ticket} is readable.</p>}
    </form>

    {checked && <form className="biz-panel biz-form" onSubmit={async (event) => {
      event.preventDefault();
      setWorking(true);
      setError("");
      setPreview(null);
      try {
        setPreview(await businessRequest<Preview>("/practice", {
          templateId: "support",
          action: { kind: "customer_reply", recipient: checked.recipient, body: reply },
        }));
      } catch (failure) {
        setError((failure as Error).message);
      } finally {
        setWorking(false);
      }
    }}>
      <h2>Rehearse a support reply</h2>
      <p>Preview the current approval policy for <code>{checked.recipient}</code>.</p>
      <label>Synthetic reply<textarea value={reply} required disabled={working} onChange={(event) => {
        setReply(event.target.value); setPreview(null); setError("");
      }} /></label>
      <div><button className="biz-primary" disabled={working}>Preview approval route</button></div>
      {preview && <div role="status" className="biz-result">
        <strong>{preview.ok ? `Review team · ${preview.reviewerTeam}` : "Action blocked"}</strong>
        <p>{preview.reason}</p>
      </div>}
    </form>}
    {preview?.ok && checked && <section className="biz-panel">
      <h2>Register a practice agent</h2>
      <p>Use the agent ID from the workload grant. A workspace admin can enable live proposals after rehearsal.</p>
      <button className="ghost-btn" onClick={() => openAgents(checked.recipient)}>Add a support agent</button>
    </section>}
    {error && <p className="ops-error" role="alert">{error}</p>}
  </>;
}
