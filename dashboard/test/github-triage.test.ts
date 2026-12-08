import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test from "node:test";
import { Pool } from "pg";
import { GET as downloadEvidence, POST as review } from "../app/api/github/triage/[id]/route";
import { GET as list, POST as propose } from "../app/api/github/triage/route";
import { GET as read } from "../app/api/github/issues/[issue]/route";
import { getDb } from "../lib/db";
import { actionDigest, configuredWorkloadInventory, githubAction, githubWorkload, issueNumber, TriageError } from "../lib/github-triage";

test("issue and action validation preserve exact approved bytes", () => {
  assert.equal(issueNumber(1), 1);
  assert.throws(() => issueNumber("1"));
  assert.throws(() => githubAction({ kind: "remove_label", value: ".." }));
  assert.throws(() => githubAction({ kind: "reply", value: "   " }));
  const workload = { tenant: "a", agent: "b", session: "c" };
  const action = githubAction({ kind: "reply", value: " Reply\n" });
  const digest = actionDigest(workload, "test/issues", 1, action);
  assert.equal(action.value, " Reply\n");
  assert.notEqual(digest, actionDigest(workload, "test/issues", 2, action));
  assert.notEqual(digest, actionDigest(workload, "test/issues", 1, { ...action, value: "Reply" }));
});

test("workload credential expiry denies only the expired credential and inventory redacts digests", (t) => {
  const tenant = process.env.MONOLITH_TENANT_ID || "default";
  const oldToken = "expired-token-fixture-for-local-test";
  const newToken = "current-token-fixture-for-local-test";
  const key = "MONOLITH_WORKLOAD_GRANTS_JSON";
  const previous = process.env[key];
  t.after(() => { if (previous === undefined) delete process.env[key]; else process.env[key] = previous; });
  const now = Math.floor(Date.now() / 1000);
  const grants = [[oldToken, now], [newToken, now + 3600]].map(([token, expires_at]) => ({
    agent_id: "worker", session_id: "rotation",
    token_sha256: createHash("sha256").update(String(token)).digest("hex"), expires_at,
  }));
  process.env[key] = JSON.stringify(grants);
  const request = (token: string) => new Request("https://fixture.test", { headers: { "x-monolith-workload-token": token } });
  assert.throws(() => githubWorkload(request(oldToken), tenant), (error) => error instanceof TriageError && error.status === 401);
  assert.equal(githubWorkload(request(newToken), tenant).session, "rotation");
  assert.deepEqual(configuredWorkloadInventory(tenant, "worker"), [{
    session_id: "rotation", expires_at: new Date((now + 3600) * 1000).toISOString(), active_credentials: 1,
  }]);
  assert.deepEqual(configuredWorkloadInventory(tenant + "-other", "worker"), []);
  process.env[key] = JSON.stringify([{ ...grants[0], expires_at: null }]);
  assert.throws(() => githubWorkload(request(oldToken), tenant), (error) => error instanceof TriageError && error.status === 503);
});

test("PostgreSQL-backed triage sends each approved action once", {
  skip: !process.env.MONOLITH_TRIAGE_TEST_DATABASE_ADMIN_URL || !process.env.DATABASE_URL,
}, async (t) => {
  const fixtureId = randomUUID();
  const tenant = `test-${fixtureId}`;
  const agent = "agent";
  const session = "session";
  const workloadToken = `workload-test-${fixtureId}`;
  const secondWorkloadToken = `second-workload-test-${fixtureId}`;
  const operatorToken = `reviewer-test-${fixtureId}`;
  const viewerToken = `viewer-test-${fixtureId}`;
  const otherOperatorToken = `unrelated-reviewer-test-${fixtureId}`;
  const admin = new Pool({ connectionString: process.env.MONOLITH_TRIAGE_TEST_DATABASE_ADMIN_URL });
  t.after(async () => {
    await admin.query("delete from monolith.github_triage_actions where tenant_id = $1", [tenant]);
    await admin.query("delete from monolith.revoked_sessions where tenant_id = $1", [tenant]);
    await admin.end();
    await getDb().end();
  });

  process.env.MONOLITH_GITHUB_REPOSITORY = "example/test-repository";
  process.env.MONOLITH_GITHUB_TOKEN = `github-test-${fixtureId}`;
  process.env.MONOLITH_TENANT_ID = tenant;
  process.env.MONOLITH_WORKLOAD_GRANTS_JSON = JSON.stringify([{
    agent_id: agent, session_id: session,
    token_sha256: createHash("sha256").update(workloadToken).digest("hex"),
  }, {
    agent_id: agent, session_id: "second-session",
    token_sha256: createHash("sha256").update(secondWorkloadToken).digest("hex"),
  }]);
  process.env.OPERATOR_TOKENS_JSON = JSON.stringify({
    reviewer: { token: operatorToken, role: "analyst", tenant_id: tenant },
    viewer: { token: viewerToken, role: "viewer", tenant_id: tenant },
    other: { token: otherOperatorToken, role: "analyst", tenant_id: `${tenant}-other` },
  });
  const writes: { url: string; method?: string; body?: BodyInit | null }[] = [];
  let ambiguousWrite = false;
  const providerFetch = t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    assert.ok(url.startsWith("https://api.github.com/repos/example/test-repository/issues/"));
    if (init.method === "GET") return Response.json({ title: "Fixture issue", body: "An issue", labels: [] });
    writes.push({ url, method: init.method, body: init.body });
    if (ambiguousWrite) throw new TypeError("fixture response lost");
    return url.endsWith("/comments") ? Response.json({ id: 42 }, { status: 201 }) : Response.json([]);
  });

  const api = "http://localhost/api/github";
  const workload = { "x-monolith-workload-token": workloadToken };
  const reviewer = { authorization: `Bearer ${operatorToken}` };
  const viewer = { authorization: `Bearer ${viewerToken}` };
  const other = { authorization: `Bearer ${otherOperatorToken}` };
  const request = (path: string, headers: Record<string, string>, body?: unknown) => new Request(`${api}${path}`, {
    headers: { ...headers, "content-type": "application/json" },
    method: body === undefined ? "GET" : "POST",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const draft = async (kind = "reply", value = "Exact draft", requestId = randomUUID(), headers = workload) => {
    const response = await propose(request("/triage", headers, { request_id: requestId, issue: 7, action: { kind, value } }));
    assert.equal(response.status, 202);
    return (await response.json()).action as { id: string; digest: string; status: string };
  };
  const decide = (action: { id: string; digest: string }, decision = "approve", headers: Record<string, string> = reviewer) => review(
    request(`/triage/${action.id}`, headers, { decision, digest: action.digest }),
    { params: Promise.resolve({ id: action.id }) },
  );
  const reconcile = (action: { id: string; digest: string }, outcome: string, note: string, headers = reviewer) => review(
    request(`/triage/${action.id}`, headers, { decision: "reconcile", digest: action.digest, outcome, note }),
    { params: Promise.resolve({ id: action.id }) },
  );
  const exportAction = async (id: string, headers: Record<string, string> = viewer) => {
    const calls = providerFetch.mock.callCount();
    const response = await downloadEvidence(request(`/triage/${id}`, headers), { params: Promise.resolve({ id }) });
    assert.equal(providerFetch.mock.callCount(), calls, "an evidence download must use only the local ledger");
    return response;
  };
  const expectStatus = async (response: Response, expected: string) => {
    assert.equal(response.status, 200);
    assert.equal((await response.json()).action.status, expected);
  };

  const issue = { params: Promise.resolve({ issue: "7" }) };
  assert.equal((await read(request("/issues/7", {}), issue)).status, 401);
  assert.equal((await read(request("/issues/7", { ...workload, "x-monolith-tenant-id": "other" }), issue)).status, 403);
  assert.equal((await (await read(request("/issues/7", workload), issue)).json()).title, "Fixture issue");

  const requestId = randomUUID();
  const reply = await draft("reply", " Exact draft\n", requestId);
  assert.equal((await exportAction(reply.id, {})).status, 401);
  assert.equal((await exportAction(reply.id, workload)).status, 401);
  assert.equal((await exportAction(reply.id, other)).status, 404);
  assert.equal((await exportAction(randomUUID())).status, 404);
  assert.equal((await exportAction("not-a-uuid")).status, 422);
  assert.equal((await draft("reply", " Exact draft\n", requestId)).id, reply.id);
  const changed = await propose(request("/triage", workload, {
    request_id: requestId, issue: 7, action: { kind: "reply", value: "Changed draft" },
  }));
  assert.equal(changed.status, 409);
  assert.equal((await decide({ ...reply, digest: "0".repeat(64) })).status, 409);
  assert.equal((await decide(reply, "approve", other)).status, 404);
  assert.equal((await decide(reply, "approve", workload)).status, 401);
  assert.equal(writes.length, 0);

  const concurrent = await Promise.all([decide(reply), decide(reply)]);
  assert.deepEqual(concurrent.map((response) => response.status).sort(), [200, 409]);
  await expectStatus(concurrent.find((response) => response.status === 200)!, "succeeded");
  assert.equal(writes[0].body, JSON.stringify({ body: " Exact draft\n" }));
  assert.equal(writes.length, 1);
  const receipt = await exportAction(reply.id);
  assert.equal(receipt.status, 200);
  assert.equal(receipt.headers.get("cache-control"), "private, no-store");
  assert.equal(receipt.headers.get("content-disposition"), `attachment; filename="monolith-approval-${reply.id}.json"`);
  const evidence = await receipt.json();
  assert.equal(evidence.schema, "project-black-monolith/github-approval-evidence@1");
  assert.equal(evidence.exported_by, "viewer");
  assert.equal(evidence.action.tenant_id, tenant);
  assert.equal(evidence.action.digest, reply.digest);
  assert.equal(evidence.action.reviewer, "reviewer");
  assert.equal(evidence.action.status, "succeeded");
  assert.equal(evidence.action.github_status, 201);
  assert.equal(evidence.action.github_comment_id, "42");
  assert.equal(Object.hasOwn(evidence.action, "value"), false);
  assert.equal(JSON.stringify(evidence).includes("Exact draft"), false);

  const denied = await draft("add_label", "needs-review");
  await expectStatus(await decide(denied, "deny"), "denied");
  assert.equal((await decide(denied)).status, 409);
  const expired = await draft();
  await admin.query("update monolith.github_triage_actions set expires_at = now() where id = $1", [expired.id]);
  const expiredEvidence = (await (await exportAction(expired.id)).json()).action;
  assert.equal(expiredEvidence.status, "expired");
  assert.equal(expiredEvidence.recorded_status, "pending");
  await expectStatus(await decide(expired), "expired");
  assert.equal(writes.length, 1);

  const label = await draft("add_label", "needs-review");
  await expectStatus(await decide(label), "succeeded");
  assert.equal(writes[1].body, JSON.stringify({ labels: ["needs-review"] }));
  const removal = await draft("remove_label", "needs review / test");
  await expectStatus(await decide(removal), "succeeded");
  assert.match(writes[2].url, /\/labels\/needs%20review%20%2F%20test$/);
  assert.equal(writes[2].method, "DELETE");

  const uncertain = await draft();
  ambiguousWrite = true;
  await expectStatus(await decide(uncertain), "uncertain");
  assert.equal((await decide(uncertain)).status, 409);
  const duplicate = await draft("reply", "Exact draft", randomUUID(), { "x-monolith-workload-token": secondWorkloadToken });
  assert.equal((await decide(duplicate)).status, 409);
  assert.equal((await reconcile(uncertain, "applied", "Checked comment 88", other)).status, 404);
  assert.equal((await reconcile({ ...uncertain, digest: "0".repeat(64) }, "applied", "Checked comment 88")).status, 409);
  assert.equal((await reconcile(uncertain, "applied", " ")).status, 422);
  const verified = await reconcile(uncertain, "applied", "Checked comment 88");
  assert.equal(verified.status, 200);
  const verifiedRow = (await verified.json()).action;
  assert.equal(verifiedRow.reconciliation_outcome, "applied");
  assert.equal(verifiedRow.reconciled_by, "reviewer");
  assert.equal(verifiedRow.reviewer, "reviewer");
  const reconciliationEvidence = (await (await exportAction(uncertain.id)).json()).action;
  assert.equal(reconciliationEvidence.reconciliation_outcome, "applied");
  assert.equal(reconciliationEvidence.reconciled_by, "reviewer");
  assert.equal(Object.hasOwn(reconciliationEvidence, "reconciliation_note"), false);
  assert.equal((await reconcile(uncertain, "not_applied", "Conflicting outcome")).status, 409);
  assert.equal((await decide(duplicate)).status, 409);
  assert.equal(writes.length, 4);

  const interrupted = await draft("add_label", "recovery label");
  const retry = await draft("add_label", "Recovery label");
  await admin.query(`update monolith.github_triage_actions
    set status = 'dispatching', reviewed_at = clock_timestamp(), reviewer = 'reviewer' where id = $1`, [interrupted.id]);
  assert.equal((await reconcile(interrupted, "not_applied", "No corresponding timeline entry")).status, 409);
  assert.equal((await decide(retry)).status, 409);
  await admin.query("update monolith.github_triage_actions set reviewed_at = now() - interval '2 minutes' where id = $1", [interrupted.id]);
  assert.equal((await reconcile(interrupted, "not_applied", "No corresponding timeline entry")).status, 200);
  assert.equal((await decide(interrupted)).status, 409);
  ambiguousWrite = false;
  await expectStatus(await decide(retry), "succeeded");
  assert.equal(writes.length, 5);

  const revoked = await draft("reply", "Reply from revoked session");
  assert.equal((await decide(revoked, "revoke_session", other)).status, 404);
  assert.equal((await decide(revoked, "revoke_session")).status, 200);
  await expectStatus(await decide(revoked), "revoked");
  const revokedEvidence = (await (await exportAction(revoked.id)).json()).action;
  assert.equal(revokedEvidence.status, "revoked");
  assert.ok(revokedEvidence.session_revoked_at);
  assert.equal((await read(request("/issues/7", workload), issue)).status, 403);
  assert.equal(writes.length, 5);

  const audit = await (await list(request("/triage", reviewer))).json();
  assert.equal(audit.can_review, true);
  assert.equal(audit.actions.find((action: { id: string }) => action.id === reply.id).github_comment_id, "42");
  const verifiedAudit = audit.actions.find((action: { id: string }) => action.id === uncertain.id);
  assert.equal(verifiedAudit.reconciliation_note, "Checked comment 88");
  assert.equal(verifiedAudit.can_reconcile, false);
  assert.ok(audit.actions.every((action: { id: string; session_revoked_at: string | null }) =>
    action.id === duplicate.id ? action.session_revoked_at === null : Boolean(action.session_revoked_at)));
  assert.deepEqual((await (await list(request("/triage", other))).json()).actions, []);

  const providerCalls = providerFetch.mock.callCount();
  const queued = await admin.query<{ id: string }>(`
    insert into monolith.github_triage_actions
      (tenant_id, agent_id, session_id, request_id, repository, issue, kind, value, digest, created_at)
    select $1, $2, 'queue-session', gen_random_uuid(), 'example/test-repository',
      7, 'reply', 'Queue fixture ' || n, repeat('1', 64), statement_timestamp()
    from generate_series(1, 55) n
    returning id`, [tenant, agent]);
  const variants = await admin.query<{ id: string; session_id: string }>(`
    insert into monolith.github_triage_actions
      (tenant_id, agent_id, session_id, request_id, repository, issue, kind, value, digest, status,
       expires_at, reviewed_at)
    select $1, $2, fixture.session, gen_random_uuid(), 'example/test-repository', 7, 'reply', 'Queue fixture',
      repeat('1', 64), fixture.status, now() + fixture.expiry, now() + fixture.review
    from (values
      ('session', 'pending', interval '5 minutes', null::interval),
      ('expired-in-queue', 'pending', interval '-1 minute', null),
      ('unconfirmed', 'uncertain', interval '5 minutes', interval '-2 minutes'),
      ('dispatch-recent', 'dispatching', interval '5 minutes', interval '0 seconds'),
      ('dispatch-interrupted', 'dispatching', interval '5 minutes', interval '-2 minutes')
    ) as fixture(session, status, expiry, review)
    returning id, session_id`, [tenant, agent]);
  assert.equal((await list(request("/triage?queue=unexpected", viewer))).status, 422);
  const firstPage = await (await list(request("/triage?queue=pending", viewer))).json();
  assert.equal(firstPage.can_review, false);
  assert.equal(firstPage.actions.length, 50);
  assert.equal(firstPage.next, firstPage.actions.at(-1).id);
  const nextPath = `/triage?queue=pending&before=${firstPage.next}`;
  const secondPage = await (await list(request(nextPath, viewer))).json();
  assert.equal(secondPage.next, null);
  const pendingIds = [...firstPage.actions, ...secondPage.actions].map((action: { id: string }) => action.id);
  assert.deepEqual(pendingIds, [...queued.rows.map(({ id }) => id).sort().reverse(), duplicate.id]);
  assert.deepEqual((await (await list(request(nextPath, other))).json()).actions, []);

  const verification = await (await list(request("/triage?queue=verification", viewer))).json();
  const expectedVerification = variants.rows
    .filter(({ session_id }) => session_id === "unconfirmed" || session_id === "dispatch-interrupted")
    .map(({ id }) => id).sort();
  assert.deepEqual(verification.actions.map(({ id }: { id: string }) => id).sort(), expectedVerification);
  assert.ok(verification.actions.every(({ can_reconcile }: { can_reconcile: boolean }) => can_reconcile));
  assert.equal(providerFetch.mock.callCount(), providerCalls, "review queues read only the local ledger");
});
