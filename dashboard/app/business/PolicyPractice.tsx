import { useState } from "react";
import { BUSINESS_ACTION_KINDS, BUSINESS_ACTION_TEAM_OVERRIDES, BUSINESS_CURRENCIES, BUSINESS_TEMPLATES, ZENDESK_STATUS_ORIGINS, ZENDESK_STATUS_TARGETS, type BusinessAction, type BusinessPolicy } from "@/lib/business-policy";
import type { HistoricalRehearsal } from "@/lib/business-history-rehearsal";
import { actionNames, businessRequest, decimalAmount, type Save } from "./business-ui";
import { HistoricalRehearsalResults } from "./HistoricalRehearsal";
import { PolicyRollback } from "./PolicyRollback";

function decimals(currency: string) {
  return new Intl.NumberFormat("en", { style: "currency", currency }).resolvedOptions().maximumFractionDigits ?? 2;
}

function minorUnits(raw: string, currency: string) {
  const digits = decimals(currency);
  const [whole, fraction = ""] = raw.split(".");
  if (!/^\d+(?:\.\d+)?$/.test(raw) || fraction.length > digits) throw new Error(`Enter an amount in ${currency} with up to ${digits} decimal places.`);
  const result = Number(whole + fraction.padEnd(digits, "0"));
  if (!Number.isSafeInteger(result)) throw new Error("Amount is too large.");
  return result;
}

type PracticeRoute = { ok: true; reason: string; reviewerTeam: string; requiredApprovals: number; configuredReviewers: number } | { ok: false; reason: string };
type PracticeResult = { current: PracticeRoute; draft: PracticeRoute };

function PracticeOutcome({ title, outcome }: { title: string; outcome: PracticeRoute }) {
  return <div className="biz-form">
    <h3>{title}</h3>
    <strong>{outcome.ok ? `Review team · ${outcome.reviewerTeam}` : "Action blocked"}</strong>
    <p>{outcome.reason}</p>
    {outcome.ok && <p>{outcome.configuredReviewers === 0 ? "No reviewers configured for this team." :
      `${outcome.configuredReviewers} configured ${outcome.configuredReviewers === 1 ? "reviewer" : "reviewers"}`}</p>}
    {outcome.ok && outcome.requiredApprovals === 2 && <p>Two reviewers required</p>}
  </div>;
}

function PracticeFields({ kind, currency }: { kind: BusinessAction["kind"]; currency: string }) {
  switch (kind) {
    case "refund":
      return <div className="biz-grid">
        <label>Order ID<input name="orderId" required /></label><label>Refund destination<input name="destination" required /></label>
        <label>Refund amount ({currency})<input name="amount" required inputMode="decimal" /></label>
      </div>;
    case "customer_reply":
      return <><label>Recipient<input name="recipient" required /></label><label>Message<textarea name="body" required /></label></>;
    case "zendesk_status":
      return <div className="biz-grid">
        <label>Zendesk ticket<input name="recipient" placeholder="zendesk:sandbox:42" required /></label>
        <label>Current status<select name="fromStatus">{ZENDESK_STATUS_ORIGINS.map((status) => <option key={status}>{status}</option>)}</select></label>
        <label>New status<select name="status">{ZENDESK_STATUS_TARGETS.map((status) => <option key={status}>{status}</option>)}</select></label>
      </div>;
    case "crm_update":
      return <><div className="biz-grid"><label>Record ID<input name="recordId" required /></label><label>Field<input name="field" required /></label></div><label>New value<textarea name="value" required /></label></>;
    case "invoice_review":
      return <><label>Invoice ID<input name="invoiceId" required /></label><label>Review note<textarea name="note" required /></label></>;
  }
}

export function PolicyPractice({ policy, policyRevision, admin, busy, save }: {
  policy: BusinessPolicy; policyRevision: number; admin: boolean; busy: boolean; save: Save;
}) {
  const [currency, setCurrency] = useState(policy.currency);
  const [threshold, setThreshold] = useState(decimalAmount(policy.refundThresholdMinor, policy.currency));
  const [defaultTeam, setDefaultTeam] = useState(policy.defaultTeam);
  const [financeTeam, setFinanceTeam] = useState(policy.financeTeam);
  const [actionTeams, setActionTeams] = useState(policy.actionTeams ?? {});
  const [twoReviewerActions, setTwoReviewerActions] = useState(policy.twoReviewerActions ?? []);
  const [sampleCurrency, setSampleCurrency] = useState(policy.currency);
  const [template, setTemplate] = useState<(typeof BUSINESS_TEMPLATES)[number]>(() => BUSINESS_TEMPLATES.find((item) => item.id === "refund") ?? BUSINESS_TEMPLATES[0]);
  const [kind, setKind] = useState<BusinessAction["kind"]>("refund");
  const [result, setResult] = useState<PracticeResult | null>(null);
  const [history, setHistory] = useState<HistoricalRehearsal | null>(null);
  const [historyDays, setHistoryDays] = useState(30);
  const [historyLimit, setHistoryLimit] = useState(25);
  const [error, setError] = useState("");
  const [running, setRunning] = useState(false);
  function draft() {
    return {
      refundThresholdMinor: minorUnits(threshold, currency), currency, defaultTeam, financeTeam,
      actionTeams: Object.fromEntries(Object.entries(actionTeams).filter(([, value]) => value !== "")),
      twoReviewerActions,
    };
  }
  async function compareHistory() {
    setRunning(true); setError(""); setHistory(null);
    try {
      setHistory(await businessRequest<HistoricalRehearsal>("/practice/history", {
        draftPolicy: draft(), days: historyDays, limit: historyLimit,
      }));
    } catch (failure) { setError((failure as Error).message); }
    finally { setRunning(false); }
  }
  return <>
    <form className="biz-panel biz-form" onChange={() => { setResult(null); setHistory(null); }} onSubmit={async (event) => {
      event.preventDefault();
      try { setError(""); await save("/policies", { policy: draft(), expectedRevision: policyRevision }, "Approval policy saved."); }
      catch (failure) { setError((failure as Error).message); }
    }}>
      <h2>Approval policy</h2>
      <p>Refunds above the threshold go to the finance team. Other refunds go to the default team.</p>
      <fieldset disabled={busy || running} className="biz-form">
      <div className="biz-grid">
        <label>Refund threshold<input required inputMode="decimal" value={threshold} onChange={(event) => setThreshold(event.target.value)} /></label>
        <label>Currency<select value={currency} onChange={(event) => setCurrency(event.target.value as typeof currency)}>{BUSINESS_CURRENCIES.map((code) => <option key={code}>{code}</option>)}</select></label>
        <label>Default review team<input required value={defaultTeam} onChange={(event) => setDefaultTeam(event.target.value)} /></label>
        <label>Finance review team<input required value={financeTeam} onChange={(event) => setFinanceTeam(event.target.value)} /></label>
      </div>
      <fieldset className="biz-form">
        <legend>Dedicated review teams</legend>
        <div className="biz-grid">{BUSINESS_ACTION_TEAM_OVERRIDES.map((action) => <label key={action}>{actionNames[action]}
          <input value={actionTeams[action] ?? ""} placeholder={action === "invoice_review" ? financeTeam : defaultTeam}
            onChange={(event) => setActionTeams({ ...actionTeams, [action]: event.target.value })} />
        </label>)}</div>
        <p>Leave a team blank to use the finance team for invoices or the default team for other actions.</p>
      </fieldset>
      <fieldset className="biz-form">
        <legend>Require two reviewers</legend>
        <div className="biz-grid">{BUSINESS_ACTION_KINDS.map((action) => <label key={action}>
          <input type="checkbox" checked={twoReviewerActions.includes(action)} onChange={(event) => setTwoReviewerActions(
            event.target.checked ? [...twoReviewerActions, action] : twoReviewerActions.filter(kind => kind !== action),
          )} />{actionNames[action]}
        </label>)}</div>
      </fieldset>
      {admin && <div><button className="biz-primary">Save policy</button></div>}
      </fieldset>
    </form>
    {admin && <PolicyRollback busy={busy || running} save={save} />}
    <form className="biz-panel biz-form" onSubmit={(event) => { event.preventDefault(); void compareHistory(); }}>
      <h2>Rehearse recent history</h2>
      <p>Compare the active policy and your draft against recent proposals using today&apos;s reviewer configuration.</p>
      <fieldset disabled={busy || running} className="biz-form">
        <div className="biz-grid">
          <label>History window<select aria-label="History window" value={historyDays} onChange={event => { setHistoryDays(Number(event.target.value)); setHistory(null); }}>
            {[7, 30, 90].map(days => <option key={days} value={days}>Last {days} days</option>)}
          </select></label>
          <label>Sample size<select aria-label="Sample size" value={historyLimit} onChange={event => { setHistoryLimit(Number(event.target.value)); setHistory(null); }}>
            {[10, 25, 50].map(limit => <option key={limit} value={limit}>{limit} proposals</option>)}
          </select></label>
        </div>
        <div><button className="ghost-btn">Compare history</button></div>
      </fieldset>
      {history && <HistoricalRehearsalResults result={history} />}
    </form>
    <form className="biz-panel biz-form" onChange={() => setResult(null)} onSubmit={async (event) => {
      event.preventDefault();
      setRunning(true); setError(""); setResult(null);
      try {
        const fields = Object.fromEntries(new FormData(event.currentTarget));
        const { amount, ...actionFields } = fields;
        const action = kind === "refund" ? { kind, ...actionFields, amountMinor: minorUnits(String(amount), sampleCurrency), currency: sampleCurrency } : { kind, ...actionFields };
        setResult(await businessRequest<PracticeResult>("/practice", { action, templateId: template.id, draftPolicy: draft() }));
      } catch (failure) { setError((failure as Error).message); }
      finally { setRunning(false); }
    }}>
      <h2>Rehearse a workflow</h2><p>Compare how the active policy and your edits route the same sample action. Rehearsal sends nothing to a connected app.</p>
      <fieldset disabled={busy || running} className="biz-form">
      <div className="biz-grid">
        <label>Workflow<select value={template.id} onChange={(event) => {
          const next = BUSINESS_TEMPLATES.find((item) => item.id === event.target.value)!;
          setTemplate(next); setKind(next.actionKinds[0]);
        }}>{BUSINESS_TEMPLATES.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
        <label>Action<select value={kind} onChange={(event) => setKind(event.target.value as BusinessAction["kind"])}>{template.actionKinds.map((item) => <option key={item} value={item}>{actionNames[item]}</option>)}</select></label>
      </div>
      <p>{template.description}</p>
      {kind === "refund" && <label>Sample refund currency<select value={sampleCurrency} onChange={(event) => setSampleCurrency(event.target.value as typeof sampleCurrency)}>
        {BUSINESS_CURRENCIES.map((code) => <option key={code}>{code}</option>)}
      </select></label>}
      <PracticeFields key={kind} kind={kind} currency={sampleCurrency} />
      {kind === "customer_reply" && template.id === "refund" && <>
        <label>Refund decision ID<input name="afterRefundId" required /></label>
        <p>A live reply requires a confirmed refund in the same case.</p>
      </>}
      <div><button className="ghost-btn">Compare routes</button></div>
      </fieldset>
      {result && <div className="biz-result biz-grid" role="status">
        <PracticeOutcome title="Active policy" outcome={result.current} />
        <PracticeOutcome title="Draft policy" outcome={result.draft} />
      </div>}
    </form>
    {error && <p className="ops-error" role="alert">{error}</p>}
  </>;
}
