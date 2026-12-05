import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test from "node:test";
import { GET as readPolicy, POST as changePolicy } from "../app/api/github/policy/route";
import { GET as readIssue } from "../app/api/github/issues/[issue]/route";
import { GET as listActions, POST as propose } from "../app/api/github/triage/route";
import { POST as review } from "../app/api/github/triage/[id]/route";
import { getDb } from "../lib/db";
import { parseGitHubPolicy, previewGitHubPolicy } from "../lib/github-policy";

test("GitHub workflow comparison preserves exact permissions", () => {
  assert.throws(() => parseGitHubPolicy({ issueReads: true, actions: ["close_issue"], reviewers: [] }));
  assert.throws(() => parseGitHubPolicy({ issueReads: true, actions: ["reply", "reply"], reviewers: [] }));
  assert.throws(() => parseGitHubPolicy({ issueReads: true, actions: [], reviewers: ["reviewer", "reviewer"] }));
  const draft = parseGitHubPolicy({ issueReads: true, actions: ["reply"], reviewers: ["Reviewer Equipe"] });
  const relative = previewGitHubPolicy(null, draft, "different-reviewer");
  assert.equal(relative.find(row => row.operation === "read")?.draft, "allowed");
  assert.equal(relative.find(row => row.operation === "propose" && "action" in row && row.action === "reply")?.draft, "requires_approval");
  assert.equal(relative.find(row => row.operation === "approve" && "action" in row && row.action === "reply")?.draft, "blocked");
});

test("published GitHub workflow governs reads, proposals and exact review", {
  skip: !process.env.MONOLITH_TRIAGE_TEST_DATABASE_ADMIN_URL || !process.env.DATABASE_URL,
}, async (t) => {
  const fixture = randomUUID();
  const tenant = `policy-${fixture}`;
  const agent = "support-agent";
  const workload = `workload-${fixture}`;
  const admin = `operator-${fixture}`;
  const approver = `approver-${fixture}`;
  const analyst = `analyst-${fixture}`;
  const outsider = `outsider-${fixture}`;
  t.after(async () => { await getDb().end(); });
  process.env.MONOLITH_GITHUB_REPOSITORY = "example/workflow";
  process.env.MONOLITH_GITHUB_TOKEN = `github-${fixture}`;
  process.env.MONOLITH_TENANT_ID = tenant;
  process.env.MONOLITH_WORKLOAD_GRANTS_JSON = JSON.stringify([{
    agent_id: agent, session_id: "session", token_sha256: createHash("sha256").update(workload).digest("hex"),
  }]);
  process.env.OPERATOR_TOKENS_JSON = JSON.stringify({
    admin: { token: admin, role: "admin", tenant_id: tenant },
    "Reviewer Équipe": { token: approver, role: "analyst", tenant_id: tenant },
    analyst: { token: analyst, role: "analyst", tenant_id: tenant },
    outsider: { token: outsider, role: "admin", tenant_id: tenant + "-other" },
  });

  let reads = 0;
  let writes = 0;
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    assert.ok(url.startsWith("https://api.github.com/repos/example/workflow/issues/"));
    if (init.method === "GET") {
      reads++;
      return Response.json({ title: "Workflow fixture", labels: [] });
    }
    writes++;
    return Response.json({ id: 700 }, { status: 201 });
  });
  const bearer = (token: string) => ({ authorization: `Bearer ${token}` });
  const caller = { "x-monolith-workload-token": workload };
  const request = (path: string, headers: Record<string, string>, body?: object) => new Request(`http://localhost/api/github${path}`, {
    method: body ? "POST" : "GET",
    headers: { ...headers, "content-type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const issue = () => readIssue(request("/issues/7", caller), { params: Promise.resolve({ issue: "7" }) });
  const submit = (kind: string) => propose(request("/triage", caller, {
    request_id: randomUUID(), issue: 7, action: { kind, value: "Fixture action" },
  }));
  const approve = (action: { id: string; digest: string }, token: string) => review(request(`/triage/${action.id}`, bearer(token), {
    decision: "approve", digest: action.digest,
  }), { params: Promise.resolve({ id: action.id }) });
  const read = (token = admin) => readPolicy(request(`/policy?agent=${agent}`, bearer(token)));
  const publish = (policy: object, expectedRevision: number) => changePolicy(request("/policy", bearer(admin), {
    operation: "publish", agent, policy, expectedRevision,
  }));
  const draft = { issueReads: false, actions: ["reply"], reviewers: ["Reviewer Équipe"] };
  assert.equal((await read(analyst)).status, 403);
  assert.equal((await (await read()).json()).revision, 0);
  const preview = await changePolicy(request("/policy", bearer(admin), { operation: "preview", agent, reviewer: "analyst", policy: draft }));
  assert.equal(preview.status, 200);
  const proposedRules = await preview.json();
  assert.equal(proposedRules.revision, 0);
  assert.equal(proposedRules.checks[0].draft, "blocked");
  assert.equal(reads + writes, 0);
  assert.equal((await (await read()).json()).revision, 0);
  const label = (await (await submit("add_label")).json()).action;
  assert.equal((await issue()).status, 200);

  const published = await publish(draft, 0);
  assert.equal(published.status, 200);
  assert.equal((await published.json()).published_by, "admin");
  assert.equal((await publish(draft, 0)).status, 409);
  assert.equal((await (await read(outsider)).json()).revision, 0);
  assert.equal((await issue()).status, 403);
  assert.equal((await submit("add_label")).status, 403);
  assert.equal((await approve(label, approver)).status, 403);
  const reply = (await (await submit("reply")).json()).action;
  assert.equal((await approve(reply, analyst)).status, 403);
  assert.equal(reads, 1);
  assert.equal(writes, 0);
  const sent = await approve(reply, approver);
  assert.equal(sent.status, 200);
  assert.equal((await sent.json()).action.status, "succeeded");
  assert.equal(writes, 1);
  assert.equal((await approve(reply, approver)).status, 409);
  const afterPolicy = (await (await submit("reply")).json()).action;
  const db = await getDb().connect();
  let inFlight: Promise<Response>;
  try {
    await db.query("begin");
    // Hold the session lock after the claim, then change the policy while
    // dispatch is waiting. The final check must see the published rules.
    await db.query("select pg_advisory_xact_lock(hashtextextended($1, 0))",
      [JSON.stringify([tenant, agent, "session"])]);
    inFlight = approve(afterPolicy, approver);
    let claimed = false;
    for (let i = 0; i < 50 && !claimed; i++) {
      const { actions } = await (await listActions(request("/triage", bearer(approver)))).json();
      claimed = actions.some((row: { id: string; status: string }) => row.id === afterPolicy.id && row.status === "dispatching");
      if (!claimed) await new Promise(resolve => setTimeout(resolve, 20));
    }
    assert.ok(claimed);
    assert.equal((await publish({ ...draft, reviewers: [] }, 1)).status, 200);
  } finally {
    await db.query("rollback");
    db.release();
  }
  const blocked = await (await inFlight).json();
  assert.equal(blocked.action.status, "failed");
  assert.equal(blocked.action.blocked_by_workflow_policy, true);
  assert.equal(writes, 1);
});
