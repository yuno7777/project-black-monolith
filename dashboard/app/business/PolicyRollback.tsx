import { useEffect, useState } from "react";
import type { BusinessPolicy } from "@/lib/business-policy";
import type { HistoricalRehearsal } from "@/lib/business-history-rehearsal";
import { actionNames, businessRequest, decimalAmount, type Save } from "./business-ui";
import { HistoricalRehearsalResults } from "./HistoricalRehearsal";

type Revision = { revision: number; actor: string; recorded_at: string; restored_from: number | null; reason: string | null };
type RevisionList = { activeRevision: number; revisions: Revision[] };
type RollbackPreview = {
  stageId: string; expiresAt: string; activeRevision: number; targetRevision: number;
  activePolicy: BusinessPolicy; targetPolicy: BusinessPolicy; impact: HistoricalRehearsal;
};

function PolicySnapshot({ heading, policy }: { heading: string; policy: BusinessPolicy }) {
  return <div className="biz-form">
    <h4>{heading}</h4>
    <dl className="biz-fields">
      <div><dt>Refund threshold</dt><dd>{policy.currency} {decimalAmount(policy.refundThresholdMinor, policy.currency)}</dd></div>
      <div><dt>Default team</dt><dd>{policy.defaultTeam}</dd></div>
      <div><dt>Finance team</dt><dd>{policy.financeTeam}</dd></div>
      <div><dt>Dedicated teams</dt><dd>{Object.entries(policy.actionTeams ?? {}).map(([kind, team]) =>
        `${actionNames[kind as keyof typeof actionNames]} · ${team}`).join(", ") || "None"}</dd></div>
      <div><dt>Two reviewers</dt><dd>{policy.twoReviewerActions?.map(kind => actionNames[kind]).join(", ") || "None"}</dd></div>
    </dl>
  </div>;
}

export function PolicyRollback({ busy, save }: { busy: boolean; save: Save }) {
  const [history, setHistory] = useState<RevisionList>();
  const [target, setTarget] = useState("");
  const [preview, setPreview] = useState<RollbackPreview>();
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    businessRequest<RevisionList>("/policies/revisions", undefined, controller.signal).then(result => {
      if (!controller.signal.aborted) setHistory(result);
    }).catch((failure: Error) => {
      if (!controller.signal.aborted) setError(failure.message);
    });
    return () => controller.abort();
  }, []);

  async function loadPreview() {
    setLoading(true); setPreview(undefined); setError(""); setReason("");
    try {
      setPreview(await businessRequest<RollbackPreview>("/policies/revisions", {
        operation: "preview", targetRevision: Number(target),
      }));
    } catch (failure) { setError((failure as Error).message); }
    finally { setLoading(false); }
  }

  return <section className="biz-panel biz-form" aria-label="Policy rollback">
    <h2>Restore a policy revision</h2>
    {error && <p className="ops-error" role="alert">{error}</p>}
    {!history && !error && <p role="status">Loading policy revisions…</p>}
    {history?.activeRevision === 0 && <p>There are no published policy revisions yet.</p>}
    {history && history.activeRevision > 0 && <>
      <p>Active revision {history.activeRevision}</p>
      <form className="biz-form" onSubmit={event => { event.preventDefault(); void loadPreview(); }}>
        <label>Earlier revision<select aria-label="Earlier revision" required value={target}
          disabled={busy || loading} onChange={event => { setTarget(event.target.value); setPreview(undefined); setReason(""); }}>
          <option value="">Choose a revision</option>
          {history.revisions.filter(item => item.revision < history.activeRevision).map(item =>
            <option key={item.revision} value={item.revision}>Revision {item.revision} · {item.actor}</option>)}
          <option value="0">Revision 0 · Built-in defaults</option>
        </select></label>
        <div><button className="ghost-btn" disabled={busy || loading || !target}>Preview rollback</button></div>
      </form>
      <details><summary>Recent policy revisions</summary>
        <ol className="biz-timeline">{history.revisions.map(item => <li key={item.revision}>
          <strong>Revision {item.revision}{item.restored_from !== null ? ` · Restored revision ${item.restored_from}` : ""}</strong>
          <span>{item.actor} · {new Date(item.recorded_at).toLocaleString()}</span>
          {item.reason && <p>{item.reason}</p>}
        </li>)}</ol>
      </details>
    </>}
    {preview && <div className="biz-form">
      <div className="biz-grid">
        <PolicySnapshot heading={`Active revision ${preview.activeRevision}`} policy={preview.activePolicy} />
        <PolicySnapshot heading={`Restore revision ${preview.targetRevision}`} policy={preview.targetPolicy} />
      </div>
      <HistoricalRehearsalResults result={preview.impact} title="Rollback impact" />
      <form className="biz-form biz-confirm" onSubmit={async event => {
        event.preventDefault();
        if (await save("/policies/revisions", { operation: "restore", stageId: preview.stageId, reason: reason.trim() },
          `Policy restored from revision ${preview.targetRevision}.`)) setPreview(undefined);
      }}>
        <p>Restoring publishes a new revision and closes pending proposals for re-review. Preview expires {new Date(preview.expiresAt).toLocaleTimeString()}.</p>
        <label>Rollback reason<textarea required maxLength={500} value={reason} onChange={event => setReason(event.target.value)} /></label>
        <div><button className="biz-primary" disabled={busy || loading || !reason.trim()}>Confirm rollback</button></div>
      </form>
    </div>}
  </section>;
}
