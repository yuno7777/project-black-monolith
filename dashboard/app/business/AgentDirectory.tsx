import { useState } from "react";
import type { BusinessWorkspace } from "@/lib/business-store";
import type { BusinessAction } from "@/lib/business-policy";
import { actionNames, businessRequest, type Save } from "./business-ui";

type Agent = BusinessWorkspace["agents"][number];
type Activity = BusinessWorkspace["activity"][number];
const kinds = Object.keys(actionNames) as BusinessAction["kind"][];

type AccessCheck = { allowed: boolean; reason: string | null };
type AccessPreview = { read: AccessCheck; propose: AccessCheck; ifLive?: AccessCheck };

function AgentAccessPreview({ agent, busy }: { agent: Agent; busy: boolean }) {
  const [recipient, setRecipient] = useState(agent.zendesk_tickets[0] ?? "");
  const [result, setResult] = useState<AccessPreview | null>(null);
  const [error, setError] = useState("");
  const [checking, setChecking] = useState(false);

  return <form className="biz-form" onSubmit={async (event) => {
    event.preventDefault();
    setChecking(true); setResult(null); setError("");
    try {
      setResult(await businessRequest<AccessPreview>("/agents/access-preview", {
        agentId: agent.agent_id, recipient: recipient.trim(),
      }));
    } catch (failure) { setError((failure as Error).message); }
    finally { setChecking(false); }
  }}>
    <label>Zendesk ticket target<input required value={recipient} placeholder="zendesk:sandbox:42" disabled={checking || busy}
      onChange={(event) => { setRecipient(event.target.value); setResult(null); setError(""); }} /></label>
    <p>Checks saved permissions and connector access without returning ticket content. Use the actual workload to test its session credentials.</p>
    <div><button className="ghost-btn" disabled={checking || busy}>{checking ? "Checking access…" : "Run access check"}</button></div>
    {error && <p className="ops-error" role="alert">{error}</p>}
    {result && <dl className="biz-fields" role="status">
      <div><dt>Read ticket</dt><dd>{result.read.allowed ? "Allowed" : result.read.reason}</dd></div>
      <div><dt>Propose a reply</dt><dd>{result.propose.allowed ? "Can submit for approval" : result.propose.reason}</dd></div>
      {result.ifLive && <div><dt>Propose a reply if enabled</dt><dd>{result.ifLive.allowed ? "Can submit for approval" : result.ifLive.reason}</dd></div>}
    </dl>}
  </form>;
}

function AgentForm({ agent, busy, save, close, zendeskTicket }: {
  agent?: Agent; busy: boolean; save: Save; close: () => void; zendeskTicket: string;
}) {
  const newSupportAgent = Boolean(zendeskTicket && !agent);
  return <form className="biz-panel biz-form" onSubmit={async (event) => {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const limit = String(fields.get("dailyWriteLimit") ?? "");
    const saved = await save("/agents", {
      agentId: fields.get("agentId"), owner: fields.get("owner"),
      allowedKinds: fields.getAll("kind"), paused: fields.has("paused"), practiceOnly: newSupportAgent || fields.has("practiceOnly"),
      zendeskTickets: String(fields.get("zendeskTickets") ?? "").split(/\r?\n/).map((target) => target.trim()).filter(Boolean),
      dailyWriteLimit: limit === "" ? null : Number(limit),
      ...(newSupportAgent ? { createOnly: true } : {}),
    }, "Agent permissions saved.");
    if (saved) close();
  }}>
    <h2>{agent ? "Edit permissions" : "Add agent"}</h2>
    <div className="biz-grid">
      <label>Agent ID<input name="agentId" required readOnly={Boolean(agent)} defaultValue={agent?.agent_id} placeholder="support-agent" /></label>
      <label>Owner<input name="owner" required defaultValue={agent?.owner} placeholder="Customer support" /></label>
    </div>
    <fieldset><legend>Permitted actions</legend>{kinds.map((kind) => <label className="biz-check" key={kind}>
      <input type="checkbox" name="kind" value={kind} defaultChecked={agent?.allowed_kinds.includes(kind) ?? (newSupportAgent && kind === "customer_reply")} />{actionNames[kind]}
    </label>)}</fieldset>
    <label>Allowed Zendesk tickets<textarea name="zendeskTickets" placeholder="zendesk:sandbox:42"
      defaultValue={agent?.zendesk_tickets.join("\n") ?? zendeskTicket} /></label>
    <p>Enter one ticket target per line. An empty list blocks Zendesk access. Sending a reply still requires approval.</p>
    <label>Daily write limit<input name="dailyWriteLimit" type="number" min={0} max={100_000} step={1}
      defaultValue={agent?.daily_write_limit ?? ""} aria-describedby="daily-write-limit-help" /></label>
    <p id="daily-write-limit-help">Leave blank for unlimited. Enter zero to pause dispatch while proposals stay open for review. The budget resets at midnight UTC.</p>
    <label className="biz-check"><input name="practiceOnly" type="checkbox" defaultChecked={agent?.practice_only ?? true} disabled={newSupportAgent} />Practice only</label>
    <p>{newSupportAgent ? "After rehearsal, edit permissions to enable live proposals." : "Clear practice only to let this agent submit actions for approval."}</p>
    <label className="biz-check"><input name="paused" type="checkbox" defaultChecked={agent?.paused} />Pause agent</label>
    <div className="biz-buttons"><button className="biz-primary" disabled={busy}>Save agent</button><button className="ghost-btn" type="button" onClick={close}>Cancel</button></div>
  </form>;
}

export function AgentDirectory({ agents, activity, admin, busy, save, zendeskTicket }: {
  agents: Agent[]; activity: Activity[]; admin: boolean; busy: boolean; save: Save; zendeskTicket: string;
}) {
  const [editing, setEditing] = useState<Agent | "new" | null>(zendeskTicket ? "new" : null);
  const [previewing, setPreviewing] = useState<string | null>(null);
  return <>
    <div className="biz-heading"><h2>Agent directory</h2>{admin && <button className="ghost-btn" onClick={() => setEditing("new")}>Add agent</button>}</div>
    {admin && editing && <AgentForm zendeskTicket={zendeskTicket} key={editing === "new" ? "" : editing.agent_id} agent={editing === "new" ? undefined : editing} busy={busy} save={save} close={() => setEditing(null)} />}
    {agents.length === 0 && <p className="biz-empty">No business agents have been registered.</p>}
    {agents.map((agent) => {
      const blocks = activity.filter((item) => item.actor === agent.agent_id && item.event === "agent_access_blocked").slice(0, 3);
      return <article className="biz-panel" key={agent.agent_id}>
      <div className="biz-heading"><h3>{agent.agent_id}</h3><span className="ops-state">{agent.paused ? "Paused" : agent.practice_only ? "Practice only" : "Live proposals"}</span></div>
      <dl className="biz-fields"><div><dt>Owner</dt><dd>{agent.owner}</dd></div><div><dt>Permitted actions</dt><dd>{agent.allowed_kinds.map((kind) => actionNames[kind]).join(", ") || "None"}</dd></div>
        <div><dt>Zendesk ticket access</dt><dd>{agent.zendesk_tickets.join("\n") || "None"}</dd></div>
        <div><dt>Daily writes reserved (UTC)</dt><dd>{agent.daily_write_limit === null
          ? `${agent.writes_reserved_today} · Unlimited`
          : `${agent.writes_reserved_today} of ${agent.daily_write_limit}`}</dd></div>
        <div><dt>Last proposal</dt><dd>{agent.last_activity ? new Date(agent.last_activity).toLocaleString() : "No proposals yet"}</dd></div></dl>
      {blocks.length > 0 && <div className="biz-form"><h4>Recent blocked actions</h4><ul className="biz-timeline">
        {blocks.map((item) => <li key={item.id}><strong>{item.note}</strong><span>{new Date(item.created_at).toLocaleString()}</span></li>)}
      </ul></div>}
      {admin && <div className="biz-buttons"><button className="ghost-btn" disabled={busy} onClick={() => setEditing(agent)}>Edit permissions</button>
        <button className="ghost-btn" disabled={busy} aria-expanded={previewing === agent.agent_id}
          onClick={() => setPreviewing(previewing === agent.agent_id ? null : agent.agent_id)}>Test Zendesk access</button>
        {!agent.paused && <button className="ghost-btn" disabled={busy} onClick={() => void save("/agents/pause", { agentId: agent.agent_id }, "Agent access paused.")}>Pause access</button>}
      </div>}
      {admin && previewing === agent.agent_id && <AgentAccessPreview agent={agent} busy={busy} key={agent.updated_at} />}
    </article>})}
  </>;
}
