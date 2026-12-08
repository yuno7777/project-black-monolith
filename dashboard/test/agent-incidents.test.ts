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
  const peer = `peer-${id}`;
  const analyst = `analyst-${id}`;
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
    peer: { token: peer, role: "admin", tenant_id: tenant },
    analyst: { token: analyst, role: "analyst", tenant_id: tenant },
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
  const assigned = (token: string) => GET(new Request(`${route}?view=assigned`, {
    headers: { authorization: `Bearer ${token}` },
  }));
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

  const inspected = await (await get(operator)).json();
  assert.deepEqual(inspected.eligible_owners, ["investigator", "peer"]);
  assert.equal(inspected.pauses[0].owner, "investigator");
  assert.equal(inspected.pauses[0].owner_revision, 0);
  assert.deepEqual((await (await assigned(operator)).json()).incidents.map((row: { agent_id: string }) => row.agent_id), [agent]);
  assert.equal((await assigned(analyst)).status, 403);
  const handoff = { agent, operation: "handoff", pauseId: first.pause.id, revision: 0,
    owner: "peer", reason: "Peer will coordinate recovery." };
  assert.equal((await change(analyst, handoff)).status, 403);
  assert.equal((await change(operator, { ...handoff, owner: "outsider" })).status, 422);
  assert.equal((await change(operator, { ...handoff, owner: "analyst" })).status, 422);
  assert.equal((await change(operator, { ...handoff, owner: "investigator" })).status, 422);
  assert.equal((await change(operator, { ...handoff, reason: " " })).status, 422);
  assert.equal((await change(outsider, { ...handoff, owner: "outsider" })).status, 409);
  const transfers = await Promise.all([change(operator, handoff), change(operator, handoff)]);
  assert.deepEqual(transfers.map(response => response.status).sort(), [200, 409]);
  assert.deepEqual((await (await assigned(operator)).json()).incidents, []);
  assert.deepEqual((await (await assigned(outsider)).json()).incidents, []);
  assert.deepEqual((await (await assigned(peer)).json()).incidents.map((row: { agent_id: string }) => row.agent_id), [agent]);
  assert.equal((await (await precise(agent, "new-session")).json()).revoked, true);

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
  assert.equal(evidence.pauses[0].owner, "peer");
  assert.equal(evidence.pauses[0].owner_revision, 1);
  assert.equal(evidence.handoffs.length, 1);
  assert.ok(Number.isFinite(Date.parse(evidence.handoffs[0].changed_at)));
  assert.deepEqual({ ...evidence.handoffs[0], changed_at: undefined }, {
    pause_id: first.pause.id, from_actor: "investigator", to_actor: "peer", changed_by: "investigator",
    reason: handoff.reason, revision: 1, changed_at: undefined,
  });
  assert.equal(evidence.eligible_owners, undefined);
  const auditPrivilege = await adminDb.query(`select
    has_table_privilege('monolith_app', 'monolith.agent_incident_handoffs', 'update') as can_update,
    has_table_privilege('monolith_app', 'monolith.agent_incident_handoffs', 'delete') as can_delete`);
  assert.deepEqual(auditPrivilege.rows[0], { can_update: false, can_delete: false });
  assert.equal(evidence.github_actions[0].status, "revoked");
  assert.equal(evidence.business_actions[0].status, "revoked");
  assert.deepEqual(evidence.source_scope.sources, ["support-guides"]);
  assert.equal(evidence.events[0].session_id, "observed-session");
  assert.doesNotMatch(JSON.stringify(evidence), /Sensitive|vector-admin|restricted-source/);
  const other = await (await get(outsider)).json();
  assert.deepEqual(other.pauses, []);
  assert.deepEqual(other.handoffs, []);
  assert.deepEqual(other.events, []);
  assert.deepEqual(other.github_actions, []);
  assert.equal(other.source_scope.available, false);

  assert.equal(await restoreSession(tenant, agent, session), false);
  const signoff = { agent, operation: "resume", pauseId: first.pause.id, note: "Reviewed scope and rotated credentials." };
  assert.equal((await change(operator, { agent, operation: "resume" })).status, 409);
  assert.equal((await change(operator, { ...signoff, note: " " })).status, 422);
  assert.equal((await change(operator, { ...signoff, pauseId: randomUUID() })).status, 409);
  assert.equal((await change(outsider, signoff)).status, 409);
  assert.equal((await (await precise(agent, "new-session")).json()).revoked, true);
  const legacyWriter = await adminDb.connect();
  try {
    await legacyWriter.query("begin");
    await legacyWriter.query("set local role monolith_app");
    await legacyWriter.query("select set_config('monolith.tenant_id',$1,true)", [tenant]);
    await assert.rejects(legacyWriter.query(`update monolith.agent_incident_pauses
      set resumed_at=clock_timestamp(),resumed_by='old-dashboard' where id=$1`, [first.pause.id]), { code: "23514" });
  } finally {
    await legacyWriter.query("rollback");
    legacyWriter.release();
  }
  const recoveries = await Promise.all([change(operator, signoff), change(operator, signoff)]);
  assert.deepEqual(recoveries.map(response => response.status).sort(), [200, 409]);
  assert.deepEqual((await (await assigned(peer)).json()).incidents, []);
  assert.equal((await change(peer, { ...handoff, revision: 1, owner: "investigator" })).status, 409);
  assert.equal((await (await precise(agent, "new-session")).json()).revoked, false);
  assert.equal((await (await precise(agent, session)).json()).revoked, true);
  assert.equal((await (await precise(agent, "observed-session")).json()).revoked, true);
  const restored = (await (await get(operator, true)).json()).pauses[0];
  assert.equal(restored.resumed_by, "investigator");
  assert.equal(restored.recovery_note, signoff.note);
  await assert.rejects(adminDb.query("update monolith.agent_incident_pauses set recovery_note='changed' where id=$1",
    [first.pause.id]), { code: "23514" });

  const { pause: nextPause } = await (await change(operator, pauseBody)).json();
  assert.notEqual(nextPause.id, first.pause.id);
  assert.equal((await change(operator, handoff)).status, 409);
  const newest = await (await get(operator)).json();
  assert.equal(newest.pauses[0].owner, "investigator");
  assert.equal(newest.pauses[0].owner_revision, 0);
  assert.equal((await change(operator, signoff)).status, 409);
  assert.equal((await (await precise(agent, "new-session")).json()).revoked, true);
  assert.equal((await change(operator, { ...signoff, pauseId: nextPause.id })).status, 200);

  const legacyAgent = agent + "-legacy";
  await adminDb.query(`insert into monolith.agent_incident_pauses
    (tenant_id,agent_id,paused_by,reason,incident_sessions,signoff_required)
    values ($1,$2,'legacy','A pause before the migration','{}',false)`, [tenant, legacyAgent]);
  assert.equal((await change(operator, { agent: legacyAgent, operation: "resume" })).status, 200);
});
