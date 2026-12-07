import { createHash } from "node:crypto";
import { isBearerToken } from "@/lib/credentials";
import { TriageError } from "@/lib/github-triage";
import { configuredReviewOperators } from "@/lib/operator-auth";
import { readJsonBody } from "@/lib/request-body";
import { zendeskActionTarget, zendeskTarget, type BusinessAction } from "@/lib/business-policy";

function configuredList(name: string): unknown[] {
  const raw = process.env[name];
  if (!raw) return [];
  try {
    const list: unknown = JSON.parse(raw);
    if (Array.isArray(list) && list.length <= 1024) return list;
  } catch { /* Emit a configuration error without exposing any credentials. */ }
  throw new TriageError(503, "business workspace configuration is invalid");
}

function identity(value: unknown): value is string {
  return typeof value === "string" && value.trim() === value && value.length >= 1 &&
    value.length <= 128 && !/[\u0000-\u001f\u007f]/.test(value);
}

function tenantReviewerTeams(tenant: string, actor?: string) {
  const reviewers = new Map<string, string[]>();
  for (const item of configuredList("MONOLITH_BUSINESS_REVIEWERS_JSON")) {
    if (!item || typeof item !== "object" || !("tenant" in item) || !identity(item.tenant) ||
        !("actor" in item) || !identity(item.actor) || !("teams" in item) ||
        !Array.isArray(item.teams) || item.teams.length > 64 || !item.teams.every(identity)) {
      throw new TriageError(503, "business reviewer configuration is invalid");
    }
    if (item.tenant === tenant && (actor === undefined || item.actor === actor)) {
      if (reviewers.has(item.actor)) throw new TriageError(503, "business reviewer configuration is ambiguous");
      reviewers.set(item.actor, item.teams);
    }
  }
  return reviewers;
}

export function reviewerTeams(tenant: string, actor: string): string[] {
  return tenantReviewerTeams(tenant, actor).get(actor) ?? [];
}

export function businessAssignmentRoster(tenant: string): Map<string, string[]> {
  const operators = configuredReviewOperators(tenant);
  return new Map([...tenantReviewerTeams(tenant)].filter(([actor]) => operators.has(actor)));
}

export function configuredReviewerCounts(tenant: string) {
  const counts = new Map<string, number>();
  for (const teams of tenantReviewerTeams(tenant).values()) {
    for (const team of new Set(teams)) counts.set(team, (counts.get(team) ?? 0) + 1);
  }
  return counts;
}

type DispatchResult = { status: "succeeded" | "failed" | "uncertain"; reference?: string };

function connectorUrl(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  try {
    const url = new URL(raw);
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    if (url.username || url.password || url.hash || url.search ||
        !(url.protocol === "https:" || (url.protocol === "http:" && local))) return undefined;
    return url.toString();
  } catch {
    return undefined;
  }
}

function findConnector(tenant: string) {
  let config: { url: string; token: string; provider: unknown } | undefined;
  for (const entry of configuredList("MONOLITH_BUSINESS_CONNECTORS_JSON")) {
    if (!entry || typeof entry !== "object" || !("tenant" in entry) || !identity(entry.tenant) ||
        !("url" in entry) || !("token" in entry) || !isBearerToken(entry.token)) {
      throw new TriageError(503, "business connector configuration is invalid");
    }
    const url = connectorUrl(entry.url);
    if (!url) throw new TriageError(503, "business connector URL is invalid");
    if (entry.tenant === tenant) {
      if (config) throw new TriageError(503, "multiple connectors configured for tenant");
      config = { url, token: entry.token, provider: "provider" in entry ? entry.provider : undefined };
    }
  }
  return config;
}

function connectorConfig(tenant: string) {
  const config = findConnector(tenant);
  if (!config) throw new TriageError(503, "configure a connector for this tenant before approving");
  return config;
}

export function usesZendeskConnector(tenant: string) {
  return findConnector(tenant)?.provider === "zendesk";
}

export function usesPrivateConnector(tenant: string) {
  return findConnector(tenant)?.provider === "private";
}

/** Resolve the operator-configured tenant endpoint before claiming an approval. */
export function businessDispatcher(tenant: string) {
  const { url, token } = connectorConfig(tenant);
  return async (id: string, action: BusinessAction): Promise<DispatchResult> => {
    try {
      const response = await fetch(url, {
        method: "POST", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(4000),
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": id },
        body: JSON.stringify({ id, tenant, action }),
      });
      if (response.status !== 200) {
        await response.body?.cancel();
        return { status: "uncertain" };
      }
      const receipt = await readJsonBody(response, 2048);
      if (receipt && typeof receipt === "object" && "id" in receipt && receipt.id === id &&
          "status" in receipt && (receipt.status === "succeeded" || receipt.status === "failed") &&
          "reference" in receipt && identity(receipt.reference)) {
        return { status: receipt.status, reference: receipt.reference };
      }
    } catch { /* A lost or malformed acknowledgement cannot prove whether a write occurred. */ }
    return { status: "uncertain" };
  };
}

const zendeskTicketId = /^[1-9][0-9]{0,17}$/;

async function zendeskInspection(tenant: string, query: Record<string, string>) {
  const { url, token, provider } = connectorConfig(tenant);
  if (provider !== "zendesk") throw new TriageError(503, "configure this tenant's connector with provider zendesk");
  const endpoint = new URL(url);
  endpoint.search = new URLSearchParams(query).toString();
  try {
    const response = await fetch(endpoint, {
      method: "GET", headers: { authorization: `Bearer ${token}` },
      redirect: "error", cache: "no-store", signal: AbortSignal.timeout(8000),
    });
    if (response.status === 403) {
      await response.body?.cancel();
      throw new TriageError(422, "the ticket is outside the configured Zendesk allowlist");
    }
    if (response.ok) {
      const result = await readJsonBody(response, query.operation === "read" ? 64 * 1024 : 2048);
      if (result && typeof result === "object") return result as Record<string, unknown>;
    } else {
      await response.body?.cancel();
    }
  } catch (error) {
    if (error instanceof TriageError) throw error;
  }
  throw new TriageError(502, "the Zendesk connector could not verify this request");
}

async function privateInspection(tenant: string, query: Record<string, string>) {
  const { url, token, provider } = connectorConfig(tenant);
  if (provider !== "private") throw new TriageError(503, "configure this tenant's connector with provider private");
  const endpoint = new URL(url);
  endpoint.search = new URLSearchParams(query).toString();
  try {
    const response = await fetch(endpoint, {
      headers: { authorization: `Bearer ${token}` },
      redirect: "error", cache: "no-store", signal: AbortSignal.timeout(4000),
    });
    if (response.status === 200) {
      const result = await readJsonBody(response, 2048);
      if (result && typeof result === "object" && "tenant" in result && result.tenant === tenant &&
          "protocol" in result && result.protocol === "monolith-private-v1") {
        return result as Record<string, unknown>;
      }
    } else {
      await response.body?.cancel();
    }
  } catch { /* Connection or schema failure leaves the verified state unchanged. */ }
  throw new TriageError(502, "the private connector could not verify this request");
}

export async function checkPrivateConnector(tenant: string) {
  const result = await privateInspection(tenant, { operation: "check" });
  if (result.status !== "ready") throw new TriageError(502, "the private connector is not ready");
  return { protocol: "monolith-private-v1" };
}

export async function lookupPrivateReceipt(tenant: string, id: string, action: BusinessAction) {
  const canonical = Object.fromEntries(Object.entries(action).sort(([left], [right]) => left < right ? -1 : Number(left > right)));
  const digest = createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
  const result = await privateInspection(tenant, { operation: "receipt", id, digest });
  if (result.id === id && result.digest === digest) {
    if (result.status === "unresolved") return null;
    if (result.status === "succeeded" && identity(result.reference)) return result.reference;
  }
  throw new TriageError(502, "the private connector returned an invalid receipt");
}

export async function checkZendeskTicket(tenant: string, ticket: unknown) {
  if (typeof ticket !== "string" || !zendeskTicketId.test(ticket)) {
    throw new TriageError(422, "enter an allowlisted Zendesk ticket ID");
  }
  const result = await zendeskInspection(tenant, { operation: "check", ticket });
  const target = typeof result.sandbox === "string" && zendeskTarget(`zendesk:${result.sandbox}:${ticket}`);
  if (result.ticket !== ticket || !target) {
    throw new TriageError(502, "the Zendesk connector returned an unexpected ticket");
  }
  return target;
}

export async function zendeskWorkloadTicket(target: NonNullable<ReturnType<typeof zendeskTarget>>, tenant: string, read: boolean) {
  const result = await zendeskInspection(tenant, { operation: read ? "read" : "check", ticket: target.ticket, sandbox: target.sandbox });
  if (result.ticket !== target.ticket || result.sandbox !== target.sandbox) {
    throw new TriageError(502, "the Zendesk connector returned an unexpected ticket");
  }
  if (!read) return target;
  const { subject, description, status } = result;
  if (typeof subject !== "string" || subject.length > 512 || typeof description !== "string" || description.length > 8000 ||
      typeof status !== "string" || !/^[a-z_]{1,32}$/.test(status)) {
    throw new TriageError(502, "the Zendesk connector returned invalid ticket content");
  }
  return { ...target, subject, description, status };
}

export async function lookupZendeskReceipt(tenant: string, id: string, action: BusinessAction) {
  const recipient = zendeskActionTarget(action);
  if (!recipient || (action.kind !== "customer_reply" && action.kind !== "zendesk_status")) {
    throw new TriageError(422, "this decision is not a Zendesk action");
  }
  // Encode the same sorted fields and separators as the connector's existing SQLite claims.
  const canonical = action.kind === "zendesk_status"
    ? `{"fromStatus": ${JSON.stringify(action.fromStatus)}, "kind": "zendesk_status", "recipient": ${JSON.stringify(action.recipient)}, "status": ${JSON.stringify(action.status)}}`
    : `{"body": ${JSON.stringify(action.body)}, "kind": "customer_reply", "recipient": ${JSON.stringify(action.recipient)}}`;
  const digest = createHash("sha256").update(canonical).digest("hex");
  const result = await zendeskInspection(tenant, { operation: "receipt", id, digest });
  if (result.id === id) {
    if (result.status === "unresolved") return null;
    const reference = result.reference;
    if (result.status === "succeeded" && typeof reference === "string" &&
        new RegExp(`^zendesk-ticket-${recipient.ticket}-${action.kind === "zendesk_status" ? "status-audit" : "comment"}-[1-9][0-9]{0,19}$`).test(reference)) {
      return reference;
    }
  }
  throw new TriageError(502, "the Zendesk connector returned an invalid receipt");
}
