import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test from "node:test";
import { Pool } from "pg";
import { GET, POST } from "../app/api/operations/agent-incidents/route";
import { GET as moduleRevocation } from "../app/api/sessions/revoked/route";
import { proposeBusinessAction, reviewBusinessAction, saveBusinessAgent } from "../lib/business-store";
import { proposeAction, reviewAction } from "../lib/github-triage-store";
import { getDb } from "../lib/db";
import { isSessionRevoked, restoreSession } from "../lib/incident-store";

test("agent incident full pause, isolation, audit export and safe resume", {
  skip: !process.env.MONOLITH_TRIAGE_TEST_DATABASE_ADMIN_URL || !process.env.DATABASE_URL,
}, async (t) => {
  const id = randomUUID();
  const tenant = `incident-${id}`;
  const otherTenant = `${tenant}-other`;
  const agent = "ticket-agent";
  const session = "registered-session";
  const operator = `operator-${id}`;
  const outsider = `outsider-${id}`;
  const viewer = `viewer-${id}`;
  const ingestToken = `module-ingest-${id}`;
  const adminDb = new Pool({ connectionString: process.env.MONOLITH_TRIAGE_TEST_DATABASE_ADMIN_URL });
  t.after(async () => {
    await adminDb.end();
    await getDb().end();
  });
  process.env.MONOLITH_TENANT_ID = tenant;
  process.env.MONOLITH_WORKLOAD_GRANTS_JSON = JSON.stringify([{
    agent_id: agent, session_id: session, token_sha256: createHash("sha256").update(id).digest("hex"),
  }]);
  process.env.OPERATOR_TOKENS_JSON = JSON.stringify({
    investigator: { token: operator, role: "admin", tenant_id: tenant },
    outsider: { token: outsider, role: "admin", tenant_id: otherTenant },
    viewer: { token: viewer, role: "viewer", tenant_id: tenant },
  });
  process.env.EVENT_INGEST_TOKENS_JSON = JSON.stringify({ [tenant]: { "vector-anchor": ingestToken } });
  process.env.VECTOR_ANCHOR_INTERNAL_URL = "http://127.0.0.1:8001";
  process.env.MONOLITH_MODULE_ADMIN_TOKEN = `vector-admin-${id}`;
  let githubRequests = 0;
  t.mock.method(globalThis, "fetch", async (url: URL | string, init: RequestInit) => {
    if (url.toString() === "http://127.0.0.1:8001/admin/source-access") {
      const headers = new Headers(init.headers);
      if (headers.get("x-monolith-tenant-id") !== tenant) return new Response(null, { status: 403 });
      assert.equal(headers.get("authorization"), `Bearer vector-admin-${id}`);
      return Response.json({ grants: [
        { agent, source: "support-guides" }, { agent: "other-agent", source: "restricted-source" },
      ] });
    }
    githubRequests++;
    throw new Error("a paused action contacted GitHub");
  });

  const route = "http://localhost/api/operations/agent-incidents";
  const get = (token: string, download = false) => GET(new Request(
    `${route}?agent=${agent}${download ? "&download=1" : ""}`, { headers: { authorization: `Bearer ${token}` } },
  ));
  const change = (token: string, payload: object) => POST(new Request(route, {
    method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify(payload),
  }));
  const precise = (name: string, ses: string) => moduleRevocation(new Request(
    `http://localhost/api/sessions/revoked?agent_id=${name}&session_id=${ses}`,
    { headers: {
      authorization: `Bearer ${ingestToken}`, "x-monolith-tenant-id": tenant,
      "x-monolith-module": "vector-anchor",
    } },
  ));
  const repo = "example/recovery";
  const workload = { tenant, agent, session };
  const comment = { kind: "reply", value: "Sensitive proposal response" } as const;
  const github = await proposeAction(workload, randomUUID(), repo, 42, comment);
  await saveBusinessAgent(tenant, "investigator", { agentId: agent, owner: "Support",
    allowedKinds: ["customer_reply"], paused: false, practiceOnly: false });
  const reply = { kind: "customer_reply", recipient: "customer", body: "Sensitive business reply" } as const;
  const business = await proposeBusinessAction(workload, {
    requestId: randomUUID(), caseId: "ticket-42", templateId: "support", action: reply,
  });
  await adminDb.query(`insert into monolith.security_events
    (event_id,occurred_at_ms,module,event_type,severity,details,tenant_id,agent_id,session_id)
    values($1,$2,'vector-anchor','retrieval','info',$3,$4,$5,'observed-session')`,
    [randomUUID(), Date.now(), { content: "Sensitive source contents" }, tenant, agent]);

  assert.equal((await get(viewer)).status, 403);
  assert.equal((await change(viewer, { agent, operation: "pause", reason: "Test incident" })).status, 403);
  assert.equal((await change(operator, { agent, operation: "pause", reason: " " })).status, 422);
  assert.equal((await (await precise(agent, session)).json()).revoked, false);

  const pauseBody = { agent, operation: "pause", reason: "Investigate access review" };
  const pauses = await Promise.all([change(operator, pauseBody), change(operator, pauseBody)]);
  assert.ok(pauses.every((response) => response.ok));
  const [first, repeat] = await Promise.all(pauses.map((response) => response.json()));
  assert.equal(first.pause.id, repeat.pause.id);
  assert.deepEqual(first.pause.incident_sessions, ["observed-session", session]);
  assert.equal((await (await precise(agent, "new-session")).json()).revoked, true);
  assert.equal((await (await precise("other-agent", session)).json()).revoked, false);
  assert.equal(await isSessionRevoked(otherTenant, agent, session), false);

  const action = await reviewAction({ tenant, repository: repo, token: "unused" }, github.id, github.digest, "approve", "investigator");
  assert.equal(action.status, "revoked");
  assert.equal(githubRequests, 0);
  let businessWrites = 0;
  const result = await reviewBusinessAction(tenant, "investigator", ["support"], {
    id: business.id, digest: business.digest, decision: "approve",
  }, async () => { businessWrites++; return { status: "succeeded" }; });
  assert.equal(result.status, "revoked");
  assert.equal(businessWrites, 0);

  const attachment = await get(operator, true);
  assert.equal(attachment.headers.get("content-disposition"), 'attachment; filename="agent-incident-ticket-agent.json"');
  const evidence = await attachment.json();
  assert.equal(evidence.paused, true);
  assert.equal(evidence.github_actions[0].status, "revoked");
  assert.equal(evidence.business_actions[0].status, "revoked");
  assert.deepEqual(evidence.source_scope.sources, ["support-guides"]);
  assert.equal(evidence.events[0].session_id, "observed-session");
  assert.doesNotMatch(JSON.stringify(evidence), /Sensitive|vector-admin|restricted-source/);
  const other = await (await get(outsider)).json();
  assert.deepEqual(other.pauses, []);
  assert.deepEqual(other.events, []);
  assert.deepEqual(other.github_actions, []);
  assert.equal(other.source_scope.available, false);

  assert.equal(await restoreSession(tenant, agent, session), false);
  assert.equal((await change(operator, { agent, operation: "resume" })).status, 200);
  assert.equal((await (await precise(agent, "new-session")).json()).revoked, false);
  assert.equal((await (await precise(agent, session)).json()).revoked, true);
  assert.equal((await (await precise(agent, "observed-session")).json()).revoked, true);
  assert.equal((await (await get(operator)).json()).pauses[0].resumed_by, "investigator");
});
