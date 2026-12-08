"""Check business decisions against a production dashboard and a loopback connector."""

import hashlib
import json
import secrets
import subprocess
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from monolith_wrap import _opener
from run_local_demo import ROOT, Runner, wait_health
from verify_github_pilot import request, require


def connector_handler(token, tenant, writes):
    class Connector(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            target = urlsplit(self.path)
            if target.path != "/actions" or self.headers.get("Authorization") != f"Bearer {token}":
                self.send_error(403)
                return
            query = parse_qs(target.query)
            result = {"tenant": tenant, "protocol": "monolith-private-v1"}
            if query == {"operation": ["check"]}:
                self.send_json({**result, "status": "ready"})
                return
            decision_id, digest = query["id"][0], query["digest"][0]
            result.update(id=decision_id, digest=digest, status="unresolved")
            for item in writes:
                content = json.dumps(item["action"], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                if item["id"] == decision_id and hashlib.sha256(content.encode()).hexdigest() == digest:
                    result.update(status="succeeded", reference="receipt-" + decision_id)
                    break
            self.send_json(result)

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            authorized = self.headers.get("Authorization") == f"Bearer {token}"
            if (self.path != "/actions" or not authorized or payload.get("tenant") != tenant
                    or not payload.get("id") or self.headers.get("Idempotency-Key") != payload["id"]):
                self.send_error(403)
                return
            writes.append(payload)
            if payload["action"].get("orderId") == "order-uncertain":
                # The provider received the action, then the connection broke.
                self.close_connection = True
                return
            self.send_json({"id": payload["id"], "status": "succeeded", "reference": "receipt-" + payload["id"]})

        def send_json(self, result):
            result = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(result)))
            self.end_headers()
            self.wfile.write(result)

    return Connector


def exercise(env, logs, port, psql):
    logs.mkdir()
    tenant = "business-smoke-" + secrets.token_hex(6)
    agent = "returns-assistant"
    operator_accounts = {
        name: {"token": secrets.token_urlsafe(32), "role": role, "tenant_id": scope}
        for name, role, scope in [
            ("manager", "admin", tenant), ("finance-reviewer", "analyst", tenant), ("finance-peer", "analyst", tenant),
            ("support-reviewer", "analyst", tenant), ("peer-manager", "admin", tenant), ("other-manager", "admin", tenant + "-other"),
            ("read-only", "viewer", tenant),
        ]
    }
    tokens = {name: {"Authorization": "Bearer " + account["token"]} for name, account in operator_accounts.items()}
    agent_token, connector_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    workload = {"X-Monolith-Workload-Token": agent_token}
    budget_token = secrets.token_urlsafe(32)
    budget_workload = {"X-Monolith-Workload-Token": budget_token}
    dashboard = ROOT / "dashboard"
    base = f"http://127.0.0.1:{port}"
    runner = Runner(logs)
    writes = []
    with ThreadingHTTPServer(("127.0.0.1", 0), connector_handler(connector_token, tenant, writes)) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        settings = {
            "MONOLITH_TENANT_ID": tenant,
            "MONOLITH_DISABLE_AUTH": "false",
            "MONOLITH_WORKLOAD_GRANTS_JSON": json.dumps([
                {"agent_id": agent, "session_id": session, "token_sha256": hashlib.sha256(token.encode()).hexdigest()}
                for session, token in [("run", agent_token), ("budget-run", budget_token)]
            ]),
            "OPERATOR_TOKENS_JSON": json.dumps(operator_accounts),
            "MONOLITH_BUSINESS_CONNECTORS_JSON": json.dumps([{
                "tenant": tenant, "url": f"http://127.0.0.1:{server.server_port}/actions", "token": connector_token,
                "provider": "private",
            }]),
            "MONOLITH_BUSINESS_REVIEWERS_JSON": json.dumps([
                {"tenant": tenant, "actor": "finance-reviewer", "teams": ["finance"]},
                {"tenant": tenant, "actor": "finance-peer", "teams": ["finance"]},
                {"tenant": tenant, "actor": "support-reviewer", "teams": ["support"]},
                {"tenant": tenant + "-other", "actor": "other-manager", "teams": ["finance"]},
            ]),
        }
        try:
            process = runner.start("business-dashboard", [
                "node", str(dashboard / "node_modules/next/dist/bin/next"), "start", "-H", "127.0.0.1", "-p", str(port),
            ], dashboard, env | settings)
            wait_health(base + "/api/ingest", process)
            check_workflow(env, psql, base + "/api/business", tenant, agent, tokens, workload, writes)
            check_write_budget(env, psql, base + "/api/business", tenant, agent, tokens, budget_workload, writes)
            check_supervisor_report(env, psql, base + "/api/business", tenant, agent, tokens, writes)
        finally:
            runner.close()
            server.shutdown()
            thread.join()
    print("Verified business refund workflow, reviewer routing, tenant isolation, revocation, and recovery with loopback provider.")


def check_workflow(env, psql, api, tenant, agent, tokens, workload, writes):
    manager = tokens["manager"]
    support = tokens["support-reviewer"]
    finance = tokens["finance-reviewer"]
    agent_record = {"agentId": agent, "owner": "Support", "allowedKinds": ["refund", "customer_reply"], "paused": False}
    refund = {"kind": "refund", "orderId": "order-test", "destination": "customer-payment-12",
              "currency": "USD", "amountMinor": 12500}
    policy = {"currency": "USD", "refundThresholdMinor": 10000, "financeTeam": "finance", "defaultTeam": "support"}

    def snapshot(auth=manager):
        return request(api, auth)

    def proposal(action, case="case-01", request_id=None, expected=202):
        response = request(api + "/proposals", workload, expected=expected, payload={
            "requestId": request_id or str(uuid4()), "caseId": case, "templateId": "refund", "action": action,
        })
        return response.get("decision")

    def review(row, auth, decision="approve", expected=200, **changes):
        result = request(api + "/decisions", auth, expected=expected, payload={
            "id": row["id"], "digest": row["digest"], "decision": decision, **changes,
        })
        return result.get("decision")

    request(api + "/agents", tokens["read-only"], payload=agent_record, expected=403)
    request(api + "/agents", manager, payload=agent_record)
    private = api + "/private-connector"
    require(request(private, manager, payload={"operation": "check"}) == {"protocol": "monolith-private-v1"}
            and not writes, "Private connector setup dispatched or returned unexpected metadata.")
    request(private, support, payload={"operation": "check"}, expected=403)
    request(private, tokens["other-manager"], payload={"operation": "check"}, expected=503)
    request(api + "/policies", manager, payload={"policy": policy})
    preview = request(api + "/practice", workload, payload={"templateId": "refund", "action": refund})
    require(preview["ok"] and preview["reviewerTeam"] == "finance", "Workload practice routing failed.")
    proposal(refund, expected=403)
    request(api + "/agents", manager, payload={**agent_record, "practiceOnly": False})
    before = snapshot()
    for amount, team in [(10000, "support"), (10001, "finance")]:
        result = request(api + "/practice", manager, payload={"action": {**refund, "amountMinor": amount}})
        require(result["ok"] and result["reviewerTeam"] == team, "Practice routed the threshold incorrectly.")
    rehearsal = {"templateId": "refund", "action": refund, "draftPolicy": {**policy, "refundThresholdMinor": 12500}}
    compare = request(api + "/practice", tokens["read-only"], payload=rehearsal)
    require(compare["current"]["reviewerTeam"] == "finance" and compare["current"]["configuredReviewers"] == 2
            and compare["draft"]["reviewerTeam"] == "support" and compare["draft"]["configuredReviewers"] == 1,
            "Rehearsal did not compare the threshold with tenant-specific reviewer counts.")
    uncovered = request(api + "/practice", manager, payload={**rehearsal, "draftPolicy": {**policy, "financeTeam": "missing"}})
    require(uncovered["draft"]["configuredReviewers"] == 0, "Rehearsal hid a team without reviewers.")
    blocked = request(api + "/practice", manager, payload={**rehearsal, "draftPolicy": {**policy, "currency": "EUR"}})
    require(blocked["current"]["ok"] and not blocked["draft"]["ok"], "Rehearsal missed an incompatible draft currency.")
    request(api + "/practice", workload, payload=rehearsal, expected=422)
    request(api + "/policies", tokens["read-only"], payload={"policy": rehearsal["draftPolicy"]}, expected=403)
    after = snapshot()
    require(all(after[key] == before[key] for key in ("decisions", "policy", "activity")) and not writes,
            "Rehearsal changed policy, decisions, activity, or provider writes.")

    request(api + "/policies", manager, payload={"policy": {**policy, "twoReviewerActions": ["refund"]}})
    key = str(uuid4())
    first = proposal(refund, request_id=key)
    require(first["required_approvals"] == 2, "The proposal did not capture its approval quorum.")
    require(proposal(refund, request_id=key)["id"] == first["id"], "A proposal retry must return the same decision.")
    proposal({**refund, "amountMinor": 25000}, request_id=key, expected=409)
    review(first, support, expected=403)
    review(first, finance, expected=409, digest="0" * 64)
    other = snapshot(tokens["other-manager"])
    require(not other["agents"] and not other["decisions"], "Another tenant can see business records.")
    review(first, tokens["other-manager"], "deny", expected=404)
    require(not writes, "A rejected review reached the connector.")

    check_deadline_escalation(env, psql, api, tenant, tokens, first, writes)
    first_reviewer, final_reviewer = check_dual_first_approval(env, psql, api, tenant, tokens, first, writes)

    def concurrent_review():
        return approval_status(api, tokens[final_reviewer], first, "final")

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = [executor.submit(concurrent_review) for _ in range(2)]
        require(sorted(f.result() for f in responses) == [200, 409], "Concurrent reviews did not resolve once.")
    require(first["id"] == writes[0]["id"], "Receipt does not match approved refund.")
    require([item["action"] for item in writes] == [refund], "Concurrent reviews changed or duplicated the refund.")
    evidence = request(api + "/cases/evidence?caseId=case-01", tokens["read-only"])
    confirmed = next(row for row in evidence["decisions"] if row["id"] == first["id"])
    require(confirmed["first_approved_by"] == first_reviewer and confirmed["reviewer"] == final_reviewer and
            confirmed["first_approved_at"] and confirmed["status"] == "succeeded",
            "Evidence did not show both distinct approvals.")
    check_dual_terminal_paths(env, psql, api, tenant, agent, tokens, policy, refund, proposal, writes)

    reply = {"kind": "customer_reply", "afterRefundId": first["id"], "recipient": "customer-12",
             "body": "We confirmed your refund."}
    override = {**policy, "actionTeams": {"customer_reply": "finance"}}
    request(api + "/policies", manager, payload={"policy": override})
    followup = proposal(reply)
    require(followup["reviewer_team"] == "finance", "Saved action team did not route the live proposal.")
    review(followup, support, expected=403)
    require(len(writes) == 1, "Reviewer from the previous team dispatched the action.")
    review(followup, finance)
    require([item["action"] for item in writes] == [refund, reply], "Reply failed after confirmed refund.")
    request(api + "/policies", manager, payload={"policy": policy})

    ambiguous = {**refund, "orderId": "order-uncertain"}
    interrupted = proposal(ambiguous, case="case-02")
    require(review(interrupted, finance)["status"] == "uncertain", "Lost acknowledgment must remain uncertain.")
    require(len(writes) == 3, "Unexpected writes before reconciliation.")

    waiting_reply = {**reply, "afterRefundId": interrupted["id"]}
    proposal(waiting_reply, case="case-02", expected=409)
    review(interrupted, finance, expected=409)
    report = snapshot()["report"]
    require(report["uncertain"] == 1 and report["succeeded"] == 2, "Report does not match provider outcomes.")
    check = {"operation": "receipt", "id": interrupted["id"], "digest": interrupted["digest"]}
    request(private, support, payload=check, expected=403)
    request(private, tokens["other-manager"], payload=check, expected=404)
    request(private, finance, payload={**check, "digest": "0" * 64}, expected=409)
    reference = "receipt-" + interrupted["id"]
    require(request(private, finance, payload=check) == {"reference": reference}, "Exact receipt did not resolve.")
    confirm = {**check, "operation": "confirm"}
    reconciled = request(private, finance, payload=confirm)["decision"]
    require(reconciled["reference"] == reference, "Verified receipt was not saved.")
    request(private, finance, payload=confirm, expected=409)
    print("Verified private connector check and exact receipt recovery after lost acknowledgement with zero replays.")
    require(reconciled["status"] == "succeeded" and len(writes) == 3, "Reconciliation caused a write.")
    revised = proposal(waiting_reply, case="case-02")
    review(revised, support, "request_changes", note="Include the reference in the reply.")
    review(revised, support, expected=409)
    corrected = proposal({**waiting_reply, "body": "Your refund was issued. Reference TEST."}, case="case-02")
    require(corrected["id"] != revised["id"] and corrected["digest"] != revised["digest"],
            "A changed reply reused an approval.")
    review(corrected, support, "deny")

    # Seed the same revocation table used by the operator quarantine and circuit breaker.
    pending = proposal(refund, case="case-revoked")
    escalation = {"id": pending["id"], "digest": pending["digest"], "note": "Supervisor review requested."}
    subprocess.run([psql, env["DATABASE_ADMIN_URL"], "-X", "-v", "ON_ERROR_STOP=1", "-c",
                    f"update monolith.business_decisions set expires_at=now()-interval '1 second' where id='{pending['id']}'"],
                   env=env, check=True, capture_output=True, timeout=15)
    request(api + "/decisions/escalation", finance, payload=escalation, expected=409)
    subprocess.run([psql, env["DATABASE_ADMIN_URL"], "-X", "-v", "ON_ERROR_STOP=1", "-c",
                    f"update monolith.business_decisions set expires_at=now()+interval '4 minutes' where id='{pending['id']}'"],
                   env=env, check=True, capture_output=True, timeout=15)
    subprocess.run(
        [psql, env["DATABASE_ADMIN_URL"], "-X", "-v", "ON_ERROR_STOP=1", "-c",
         f"insert into monolith.revoked_sessions(tenant_id,agent_id,session_id,reason,triggered_by) "
         f"values ('{tenant}','{agent}','run','acceptance','test')"],
        env=env, check=True, capture_output=True, timeout=15,
    )
    request(api + "/decisions/escalation", finance, payload=escalation, expected=403)
    require(not request(api + "?view=decisions&status=due_soon", manager)["decisions"],
            "The approaching-deadline queue included a revoked session.")
    proposal(refund, case="case-blocked", expected=403)
    require(review(pending, finance)["status"] == "revoked", "Revocation must be visible to the reviewer.")
    final = snapshot()
    expected_statuses = {first["id"]: "succeeded", followup["id"]: "succeeded", interrupted["id"]: "succeeded",
                         revised["id"]: "changes_requested", corrected["id"]: "denied", pending["id"]: "revoked"}
    require({r["id"]: r["status"] for r in final["decisions"]} == expected_statuses,
            "Inbox outcomes disagree with the recorded workflow.")
    require(final["report"]["succeeded"] == 3 and final["report"]["uncertain"] == 0 and
            final["report"]["changes_requested"] == 1 and final["report"]["denied"] == 1,
            "Final business report does not reflect the reconciled workflow.")
    require(final["report"]["escalated"] == 0, "Resolved proposals remained in the open escalation queue.")
    require({a["decision_id"] for a in final["activity"] if a["decision_id"]} == set(expected_statuses),
            "Activity did not include each decision.")
    require(len(writes) == 3, "Revoked workload dispatched an action.")
    # Query as the deployed database role without an application-side WHERE clause.
    # A missing RLS policy would leak rows even if the dashboard's filter is correct.
    for scope, count in [(tenant, len(expected_statuses)), (tenant + "-other", 0)]:
        result = subprocess.run(
            [psql, env["DATABASE_URL"], "-XqAt", "-v", "ON_ERROR_STOP=1", "-c",
             f"set role monolith_app; set monolith.tenant_id = '{scope}'; select count(*) from monolith.business_decisions"],
            env=env, check=True, capture_output=True, text=True, timeout=15,
        )
        require(result.stdout.strip() == str(count), "Restricted database role failed tenant isolation check.")

    check_case_handoffs(api, tokens, writes)
    check_historical_rehearsal(env, psql, api, tenant, tokens, policy, pending["id"], writes)
    check_history_pages(env, psql, api, tenant, tokens, first["id"], pending["id"], writes)
    check_policy_rollback(env, psql, api, tenant, tokens, policy, first["id"], writes)


def check_write_budget(env, psql, api, tenant, agent, tokens, workload, writes):
    manager, finance, peer = (tokens[name] for name in ("manager", "finance-reviewer", "finance-peer"))
    settings = {"agentId": agent, "owner": "Support", "allowedKinds": ["refund", "customer_reply"],
                "paused": False, "practiceOnly": False}

    def set_limit(limit):
        request(api + "/agents", manager, payload={**settings, "dailyWriteLimit": limit})

    def usage():
        row = next(row for row in request(api, tokens["read-only"])["agents"] if row["agent_id"] == agent)
        return row["daily_write_limit"], row["writes_reserved_today"]

    def proposal(name):
        return request(api + "/proposals", workload, expected=202, payload={
            "requestId": str(uuid4()), "caseId": name, "templateId": "refund",
            "action": {"kind": "refund", "orderId": name, "destination": "customer-payment-12",
                       "currency": "USD", "amountMinor": policy["refundThresholdMinor"] + 1},
        })["decision"]

    starting_writes = len(writes)
    require(usage() == (None, starting_writes), "Unlimited dispatches were not counted or a revoked action took a slot.")
    request(api + "/agents", tokens["read-only"], payload={**settings, "dailyWriteLimit": 0}, expected=403)
    for invalid in (-1, 1.5, 100001, "2", True):
        request(api + "/agents", manager, payload={**settings, "dailyWriteLimit": invalid}, expected=422)
    policy = request(api, manager)["policy"]
    request(api + "/policies", manager, payload={"policy": {**policy, "twoReviewerActions": ["refund"]}})

    first, second = proposal("budget-01"), proposal("budget-02")
    set_limit(0)
    for row in (first, second):
        require(approval_status(api, finance, row, "first") == 200, "First approval should be allowed at zero budget.")
    require(approval_status(api, peer, first, "final") == 429 and usage() == (0, starting_writes)
            and len(writes) == starting_writes, "Zero budget allowed a provider write or changed usage.")

    set_limit(starting_writes + 1)
    request(api + "/agents", manager, payload=settings)
    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(lambda row: approval_status(api, peer, row, "final"), (first, second)))
    require(sorted(responses) == [200, 429] and len(writes) == starting_writes + 1,
            "Concurrent final approvals exceeded the agent budget or lost available capacity.")
    retry = (first, second)[responses.index(429)]
    pending = request(api + "?view=decisions&status=pending", manager)["decisions"]
    require(any(row["id"] == retry["id"] and row["first_approved_by"] == "finance-reviewer" for row in pending),
            "Budget exhaustion consumed the pending proposal or its first approval.")
    require(usage() == (starting_writes + 1, starting_writes + 1), "Legacy settings save changed the budget or usage.")
    require(not request(api, tokens["other-manager"])["agents"], "Another tenant could see agent usage.")

    subprocess.run([psql, env["DATABASE_ADMIN_URL"], "-Xq", "-v", "ON_ERROR_STOP=1", "-c",
                    f"update monolith.business_agent_write_usage set budget_day=budget_day-1 where tenant_id='{tenant}'"],
                   env=env, check=True, capture_output=True, timeout=15)
    require(usage() == (starting_writes + 1, 0), "The workspace displayed yesterday's counter.")
    require(approval_status(api, peer, retry, "final") == 200 and usage() == (starting_writes + 1, 1)
            and len(writes) == starting_writes + 2, "New UTC day did not restore dispatch capacity exactly once.")
    set_limit(None)
    require(usage() == (None, 1), "Clearing the limit reset today's usage.")
    print("Verified agent write budgets: zero dispatched 0, concurrent final approvals returned 200/429 with 1 write, UTC rollover allowed 1 retry.")


def check_supervisor_report(env, psql, api, tenant, agent, tokens, writes):
    subprocess.run([psql, env["DATABASE_ADMIN_URL"], "-Xq", "-v", "ON_ERROR_STOP=1", "-c", f"""
        insert into monolith.business_cases (tenant_id,case_id,template_id)
        values ('{tenant}','report-case','support');
        insert into monolith.business_decisions
          (tenant_id,agent_id,session_id,request_id,case_id,template_id,action,digest,reviewer_team,reason,
           status,created_at,expires_at,reviewed_at)
        select '{tenant}','{agent}',sessions.session,gen_random_uuid(),'report-case','support',
          '{{"kind":"customer_reply","recipient":"zendesk:sandbox:42","body":"PRIVATE-DRAFT"}}',
          repeat('a',64),'report-scope','PRIVATE-REASON',sessions.status,now()-sessions.age,
          now()+interval '1 hour',now()-sessions.reviewed
        from (
          values ('budget-run','pending',interval '30 minutes',null::interval),
            ('run','pending',interval '45 minutes',null::interval),
            ('budget-run','dispatching',interval '10 days',interval '9 days'),
            ('budget-run','uncertain',interval '10 days',interval '9 days'),
            ('budget-run','denied',interval '9 days',interval '8 days')
          union all select 'budget-run','denied',interval '2 hours',interval '1 hour' from generate_series(1,20)
        ) sessions(session,status,age,reviewed);
        insert into monolith.business_activity (tenant_id,actor,event,note,created_at)
        values ('{tenant}','report-probe','agent_access_blocked','PRIVATE-NOTE',now()),
          ('{tenant}','report-probe','agent_access_blocked','PRIVATE-NOTE',now()-interval '8 days');
        """], env=env, check=True, capture_output=True, timeout=15)
    viewer = tokens["read-only"]
    endpoint = api + "/report"
    query = f"?team=report-scope&agent={agent}"
    starting_writes = len(writes)
    report = request(endpoint + query, viewer)
    require(report["backlog"] == 1 and 1800 <= report["oldest_pending_seconds"] < 1860,
            "Backlog included a revoked session or aged from the wrong proposal.")
    require(report["turnaround"] == report["denials"] == 20 and report["mean_review_seconds"] == 3600,
            "Recent review metrics included older or unreviewed decisions.")
    require(report["receipts"] == 2 and report["blocked"] is None and not report["decisions"],
            "Report omitted an unresolved receipt or included unrequested evidence.")
    receipts = request(endpoint + query + "&metric=receipts", viewer)
    require(len(receipts["decisions"]) == 2 and all(row["status"] == "uncertain" for row in receipts["decisions"]),
            "Receipt evidence excluded an interrupted dispatch.")
    denied = request(endpoint + query + "&metric=denials", viewer)
    require(len(denied["decisions"]) == 15 and "PRIVATE" not in json.dumps(denied),
            "Decision evidence was unbounded or exposed draft data.")
    blocks = request(endpoint + "?agent=report-probe&metric=blocked", viewer)
    require(blocks["blocked"] == len(blocks["blocks"]) == 1 and "PRIVATE" not in json.dumps(blocks),
            "Access-block evidence included an old record or private notes.")
    require(request(endpoint + "?agent=missing&team=report-scope", viewer)["denials"] == 0,
            "Exact agent scope failed.")
    outsider = request(endpoint + query + "&metric=denials", tokens["other-manager"])
    require(outsider["denials"] == 0 and not outsider["decisions"], "Report leaked another tenant's data.")
    request(endpoint, {}, expected=401)
    request(endpoint + "?metric=blocked&team=report-scope", viewer, expected=422)
    request(endpoint + "?metric=__proto__", viewer, expected=422)
    require(len(writes) == starting_writes, "Supervisory reporting caused a write.")
    print("Verified supervisor reports: 1 active, 20 denials, 2 unresolved, 1 recent block; 15-row drill-down and zero writes.")


def check_policy_rollback(env, psql, api, tenant, tokens, policy, first_id, writes):
    manager, peer, viewer = (tokens[name] for name in ("manager", "peer-manager", "read-only"))
    endpoint = api + "/policies/revisions"
    before = request(endpoint, manager)["activeRevision"]
    calls = len(writes)
    request(endpoint, viewer, expected=403)
    require(request(endpoint, tokens["other-manager"]) == {"activeRevision": 0, "revisions": []},
            "Policy history disclosed another tenant's revisions.")

    def publish(threshold, expected_revision, expected=200):
        return request(api + "/policies", manager, expected=expected,
                       payload={"policy": {**policy, "refundThresholdMinor": threshold}, "expectedRevision": expected_revision})

    def preview(target):
        return request(endpoint, manager, payload={"operation": "preview", "targetRevision": target})

    def restore(stage):
        return {"operation": "restore", "stageId": stage["stageId"], "reason": "Restore the reviewed threshold."}

    publish(13000, before)
    target = before + 1
    publish(13000, target)
    require(request(endpoint, manager)["activeRevision"] == target, "Saving an identical policy created a revision.")
    publish(14000, target)
    publish(14500, target, expected=409)
    outdated = preview(target)
    require(outdated["activeRevision"] == target + 1 and outdated["targetPolicy"]["refundThresholdMinor"] == 13000,
            "Preview did not identify the exact target revisions.")
    request(endpoint, peer, payload=restore(outdated), expected=409)
    request(endpoint, tokens["other-manager"], payload=restore(outdated), expected=409)
    publish(12000, target + 1)
    request(endpoint, manager, payload=restore(outdated), expected=409)
    expired = preview(target)
    require(expired["impact"]["summary"]["teamChanged"] > 0, "Rollback preview missed the changed threshold.")

    def sql(statement):
        subprocess.run([psql, env["DATABASE_ADMIN_URL"], "-X", "-v", "ON_ERROR_STOP=1", "-c", statement],
                       env=env, check=True, capture_output=True, timeout=15)

    sql(f"update monolith.business_policy_rollback_stages set expires_at=now()-interval '1 second' where id='{expired['stageId']}'")
    request(endpoint, manager, payload=restore(expired), expected=409)
    sql(f"""
        insert into monolith.business_cases (tenant_id,case_id,template_id)
        values ('{tenant}','rollback-safety','refund');
        insert into monolith.business_decisions
          (tenant_id,agent_id,session_id,request_id,case_id,template_id,action,digest,reviewer_team,reason,status)
        select tenant_id,agent_id,session_id,gen_random_uuid(),'rollback-safety',template_id,action,digest,
          reviewer_team,'Rollback fixture',fixture.status
        from monolith.business_decisions cross join (values ('pending'),('dispatching')) fixture(status)
        where tenant_id='{tenant}' and id='{first_id}'
    """)
    stage = preview(target)
    active = request(api, viewer)
    require(active["policy"]["refundThresholdMinor"] == 12000, "Preview changed the active policy.")
    request(endpoint, manager, payload={**restore(stage), "reason": " "}, expected=422)

    def commit(_):
        body = json.dumps(restore(stage)).encode()
        req = urllib.request.Request(endpoint, body, {"Content-Type": "application/json", **manager})
        try:
            response = _opener(use_proxy=False).open(req, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status

    with ThreadPoolExecutor(max_workers=2) as executor:
        statuses = sorted(executor.map(commit, range(2)))
    require(statuses == [200, 409], "Concurrent confirmation restored the policy more than once.")
    history = request(endpoint, manager)
    latest = history["revisions"][0]
    require(history["activeRevision"] == target + 3 and latest["restored_from"] == target and
            latest["actor"] == "manager" and latest["reason"] == restore(stage)["reason"],
            "Revision history did not record an exact rollback.")
    state = request(api, viewer)
    require(state["policy"]["refundThresholdMinor"] == 13000 and
            state["policyRevision"] == history["activeRevision"], "The restored policy does not match the reviewed revision.")
    decisions = request(api + "?view=decisions&caseId=rollback-safety", viewer)["decisions"]
    require({row["status"] for row in decisions} == {"stale", "uncertain"} and len(writes) == calls,
            "Rollback resumed obsolete approvals or dispatched provider work.")
    return {"activeRevision": history["activeRevision"], "targetForBrowser": target + 2}

def check_historical_rehearsal(env, psql, api, tenant, tokens, policy, old_id, writes):
    subprocess.run(
        [psql, env["DATABASE_ADMIN_URL"], "-X", "-v", "ON_ERROR_STOP=1", "-c",
         f"update monolith.business_decisions set created_at=now()-interval '8 days' "
         f"where tenant_id='{tenant}' and id='{old_id}'"],
        env=env, check=True, capture_output=True, timeout=15,
    )
    viewer = tokens["read-only"]
    endpoint = api + "/practice/history"
    draft = {**policy, "refundThresholdMinor": 12500, "defaultTeam": "supervisors",
             "twoReviewerActions": ["customer_reply"]}
    payload = {"draftPolicy": draft, "days": 30, "limit": 25}
    before = request(api, viewer)
    provider_calls = len(writes)
    current = request(endpoint, viewer, payload=payload)
    summary = current["summary"]
    require(summary["sampled"] == summary["changed"] == summary["teamChanged"] == 6 and
            summary["approvalsChanged"] == 3 and summary["draftCoverageGaps"] == 6 and
            current["affectedAgents"] == ["returns-assistant"], "Historical policy impact did not match recorded proposals.")
    require(all("action" not in row and "digest" not in row for row in current["rows"]) and
            "customer-payment-12" not in json.dumps(current) and
            "We confirmed your refund." not in json.dumps(current), "Rehearsal returned proposal content.")
    recent = request(endpoint, viewer, payload={**payload, "days": 7})
    limited = request(endpoint, viewer, payload={**payload, "limit": 1})
    require(recent["summary"]["sampled"] == 5 and old_id not in [row["id"] for row in recent["rows"]] and
            [row["id"] for row in limited["rows"]] == [current["rows"][0]["id"]],
            "Rehearsal ignored the requested window or limit.")
    blocked = request(endpoint, viewer, payload={**payload, "draftPolicy": {**policy, "currency": "EUR"}})
    require(blocked["summary"]["newlyBlocked"] == 3, "Rehearsal did not identify refunds blocked by the draft.")
    foreign = request(endpoint, tokens["other-manager"], payload=payload)
    require(foreign["summary"]["sampled"] == 0 and not foreign["rows"], "Rehearsal disclosed another tenant's proposals.")
    request(endpoint, {}, payload=payload, expected=401)
    for invalid in ({"days": 91}, {"limit": 51}, {"limit": 1.5}, {"draftPolicy": {"refundThresholdMinor": 1}}):
        request(endpoint, viewer, payload={**payload, **invalid}, expected=422)
    require(request(api, viewer) == before and len(writes) == provider_calls,
            "Historical rehearsal changed workspace state or called a provider.")

def approval_status(api, auth, row, stage):
    body = json.dumps({"id": row["id"], "digest": row["digest"], "decision": "approve", "approvalStage": stage}).encode()
    req = urllib.request.Request(api + "/decisions", body, {"Content-Type": "application/json", **auth})
    try:
        response = _opener(use_proxy=False).open(req, timeout=15)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status


def check_dual_terminal_paths(env, psql, api, tenant, agent, tokens, policy, refund, proposal, writes):
    case = "dual-approval-safety-fixture"
    finance, peer, manager = (tokens[name] for name in ("finance-reviewer", "finance-peer", "manager"))
    endpoint = api + "/decisions"
    provider_calls = len(writes)

    def sql(statement):
        subprocess.run([psql, env["DATABASE_ADMIN_URL"], "-X", "-v", "ON_ERROR_STOP=1", "-c", statement],
                       env=env, check=True, capture_output=True, timeout=15)

    def final(row):
        return {"id": row["id"], "digest": row["digest"], "decision": "approve", "approvalStage": "final"}

    removed_session = f"tenant_id='{tenant}' and agent_id='{agent}' and session_id='run'"
    try:
        expired, revoked, stale = [proposal(refund, case=case) for _ in range(3)]
        for row in (expired, revoked, stale):
            require(approval_status(api, finance, row, "first") == 200, "Could not record the first approval for a safety fixture.")
        sql(f"update monolith.business_decisions set expires_at=now()-interval '1 second' "
            f"where tenant_id='{tenant}' and id='{expired['id']}'")
        require(request(endpoint, peer, payload=final(expired))["decision"]["status"] == "expired",
                "An expired proposal reached final dispatch.")
        sql("insert into monolith.revoked_sessions(tenant_id,agent_id,session_id,reason,triggered_by) "
            f"values ('{tenant}','{agent}','run','approval fixture','test')")
        require(request(endpoint, peer, payload=final(revoked))["decision"]["status"] == "revoked",
                "A revoked proposal reached final dispatch.")
        sql("delete from monolith.revoked_sessions where " + removed_session)
        request(api + "/policies", manager, payload={"policy": policy})
        request(endpoint, peer, payload=final(stale), expected=409)
        require(len(writes) == provider_calls, "An expired, revoked or stale dual approval called the provider.")
    finally:
        sql(f"delete from monolith.revoked_sessions where {removed_session};"
            f"delete from monolith.business_activity a using monolith.business_decisions d "
            f"where a.tenant_id=d.tenant_id and a.decision_id=d.id and d.tenant_id='{tenant}' and d.case_id='{case}';"
            f"delete from monolith.business_decisions where tenant_id='{tenant}' and case_id='{case}';"
            f"delete from monolith.business_cases where tenant_id='{tenant}' and case_id='{case}'")


def check_dual_first_approval(env, psql, api, tenant, tokens, decision, writes):
    direct = subprocess.run(
        [psql, env["DATABASE_URL"], "-XqAt", "-v", "ON_ERROR_STOP=1", "-c",
         f"set role monolith_app; set monolith.tenant_id='{tenant}'; "
         f"update monolith.business_decisions set status='dispatching',reviewer='finance-reviewer',reviewed_at=now() "
         f"where tenant_id='{tenant}' and id='{decision['id']}'"],
        env=env, capture_output=True, text=True, timeout=15,
    )
    require(direct.returncode != 0 and "business_dispatch_approval_quorum" in direct.stderr,
            "The database did not refuse an approval without quorum.")
    reviewers = ("finance-reviewer", "finance-peer")
    require(approval_status(api, tokens[reviewers[0]], decision, "final") == 409,
            "A final-stage request was accepted before the first approval.")
    provider_calls = len(writes)
    with ThreadPoolExecutor(max_workers=2) as executor:
        statuses = list(executor.map(lambda name: approval_status(api, tokens[name], decision, "first"), reviewers))
    require(sorted(statuses) == [200, 409], "Two first-stage requests did not produce exactly one approval.")
    first_reviewer = reviewers[statuses.index(200)]
    final_reviewer = reviewers[statuses.index(409)]
    record = request(api + f"?view=decisions&id={decision['id']}", tokens["read-only"])["decisions"][0]
    require(record["status"] == "pending" and record["first_approved_by"] == first_reviewer and
            record["reviewer"] is None and record["digest"] == decision["digest"] and len(writes) == provider_calls,
            "The first approval altered or dispatched the pending action.")
    require(approval_status(api, tokens[first_reviewer], decision, "final") == 409,
            "A reviewer could approve the same proposal twice.")
    require(approval_status(api, tokens[final_reviewer], decision, "first") == 409,
            "A stale first-approval request was treated as a final approval.")
    return first_reviewer, final_reviewer


def check_deadline_escalation(env, psql, api, tenant, tokens, decision, writes):
    subprocess.run(
        [psql, env["DATABASE_ADMIN_URL"], "-X", "-v", "ON_ERROR_STOP=1", "-c",
         f"update monolith.business_decisions set expires_at=now()+interval '4 minutes' "
         f"where tenant_id='{tenant}' and id='{decision['id']}'"],
        env=env, check=True, capture_output=True, timeout=15,
    )
    finance, manager, viewer = (tokens[name] for name in ("finance-reviewer", "manager", "read-only"))
    baseline = request(api + "?view=decisions&status=due_soon", viewer)["decisions"]
    require([row["id"] for row in baseline] == [decision["id"]] and baseline[0]["due_soon"],
            "The approaching-deadline queue missed a pending decision.")
    endpoint = api + "/decisions/escalation"
    payload = {"id": decision["id"], "digest": decision["digest"], "note": "Supervisor review requested."}
    request(endpoint, viewer, payload=payload, expected=403)
    request(endpoint, tokens["support-reviewer"], payload=payload, expected=403)
    request(endpoint, tokens["other-manager"], payload=payload, expected=404)
    request(endpoint, finance, payload={**payload, "note": " "}, expected=422)
    request(endpoint, finance, payload={**payload, "digest": "0" * 64}, expected=409)
    provider_calls = len(writes)

    def compete(auth):
        req = urllib.request.Request(endpoint, json.dumps(payload).encode(), {"Content-Type": "application/json", **auth})
        try:
            response = _opener(use_proxy=False).open(req, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(compete, (manager, finance)))
    require(sorted(results) == [200, 409], "Concurrent escalation wrote more than one audit event.")
    workspace = request(api + "?status=escalated", viewer)
    records = workspace["decisions"]
    require(len(records) == 1 and records[0]["id"] == decision["id"] and records[0]["status"] == "pending" and
            records[0]["reviewer_team"] == baseline[0]["reviewer_team"] and
            records[0]["expires_at"] == baseline[0]["expires_at"] and records[0]["digest"] == decision["digest"] and
            workspace["report"]["due_soon"] == 1 and workspace["report"]["escalated"] == 1,
            "Escalation changed the approval or failed to enter the supervisor's queue.")
    evidence = request(api + "/cases/evidence?caseId=case-01", viewer)
    entries = [row for row in evidence["activity"] if row["event"] == "deadline_escalated"]
    audited = next(row for row in evidence["decisions"] if row["id"] == decision["id"])
    require(len(entries) == 1 and entries[0]["actor"] == audited["escalated_by"] and
            audited["escalated_at"] and "note" not in entries[0], "Case evidence missed or leaked escalation data.")
    require(len(writes) == provider_calls, "Escalating a deadline called the provider.")


def check_case_handoffs(api, tokens, writes):
    assignment = api + "/cases"
    options = assignment + "?transferCaseId=case-02"
    finance, support, manager = (tokens[name] for name in ("finance-reviewer", "support-reviewer", "manager"))
    provider_calls = len(writes)
    request(options, finance, expected=409)
    request(assignment, finance, payload={"operation": "claim", "caseId": "case-02"})
    require(request(options, finance) == {"assignee": "finance-reviewer", "recipients": ["finance-peer", "support-reviewer"]},
            "Case handoff choices included an ineligible operator.")
    request(options, support, expected=403)
    request(options, tokens["read-only"], expected=403)
    request(options, tokens["other-manager"], expected=404)
    handoff = {"operation": "transfer", "caseId": "case-02",
               "expectedAssignee": "finance-reviewer", "recipient": "support-reviewer"}
    request(assignment, support, payload=handoff, expected=403)
    request(assignment, manager, payload={**handoff, "recipient": "other-manager"}, expected=403)
    request(assignment, manager, payload={**handoff, "recipient": "read-only"}, expected=403)
    request(assignment, manager, payload={**handoff, "expectedAssignee": "previous-owner"}, expected=409)

    def competing_handoff():
        req = urllib.request.Request(assignment, json.dumps(handoff).encode(),
                                     {"Content-Type": "application/json", **manager})
        try:
            response = _opener(use_proxy=False).open(req, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: competing_handoff(), range(2)))
    require(sorted(results) == [200, 409], "Concurrent handoffs did not preserve a single owner.")
    current = request(assignment + "?filter=mine", support)
    require(any(case["case_id"] == "case-02" and case["assignee"] == "support-reviewer" for case in current["cases"]),
            "The transfer did not move the case to the receiving reviewer.")
    evidence = request(assignment + "/evidence?caseId=case-02", tokens["read-only"])
    transfers = [row for row in evidence["activity"] if row["event"] == "case_transferred"]
    require(evidence["case"]["assignee"] == "support-reviewer" and len(transfers) == 1 and
            transfers[0]["actor"] == "manager" and transfers[0]["handoff_from"] == "finance-reviewer" and
            transfers[0]["handoff_to"] == "support-reviewer" and "note" not in transfers[0],
            "Case evidence did not contain the exact audited handoff.")
    require(len(writes) == provider_calls, "Transferring case ownership called the provider.")


def check_history_pages(env, psql, api, tenant, tokens, first_id, old_id, writes):
    """Verify fixed-size read views and search against an older decision."""
    subprocess.run(
        [psql, env["DATABASE_ADMIN_URL"], "-X", "-v", "ON_ERROR_STOP=1", "-c", f"""
        insert into monolith.business_decisions
          (tenant_id,agent_id,session_id,request_id,case_id,template_id,action,digest,reviewer_team,reason,status,created_at)
        select d.tenant_id,d.agent_id,d.session_id,gen_random_uuid(),d.case_id,d.template_id,
          d.action,d.digest,d.reviewer_team,'History fixture','denied',statement_timestamp()
        from monolith.business_decisions d cross join generate_series(1,55)
        where d.tenant_id='{tenant}' and d.id='{first_id}';
        insert into monolith.business_activity (tenant_id,decision_id,actor,event,note,created_at)
        select '{tenant}','{first_id}','fixture-reviewer','reviewed','History activity',statement_timestamp()
        from generate_series(1,105);
        """], env=env, check=True, capture_output=True, timeout=15,
    )
    viewer = tokens["read-only"]
    provider_calls = len(writes)
    history = request(api + "?view=decisions", viewer)
    require(set(history) == {"decisions", "next"} and len(history["decisions"]) == 50 and history["next"],
            "Decision page included unrelated workspace data or exceeded its limit.")
    tail = request(api + f"?view=decisions&before={history['next']}", viewer)
    records = [row["id"] for row in history["decisions"] + tail["decisions"]]
    require(len(records) == len(set(records)) == 61 and old_id not in records[:50] and old_id in records[50:],
            "Decision pages lost an older decision or returned duplicate rows.")
    matched = request(api + "?view=decisions&search=CASE-REVOKED", viewer)
    require([row["id"] for row in matched["decisions"]] == [old_id], "Search missed an older decision.")
    require(not request(api + "?view=decisions&search=%25", viewer)["decisions"], "Search treated % as a wildcard.")
    activity = request(api + "?view=activity", viewer)
    require(set(activity) == {"activity", "activityNext"} and len(activity["activity"]) == 100 and activity["activityNext"],
            "Activity page included unrelated workspace data or exceeded its limit.")
    older = request(api + f"?view=activity&activityBefore={activity['activityNext']}", viewer)
    require(not {row["id"] for row in activity["activity"]} & {row["id"] for row in older["activity"]},
            "Activity pages overlap.")
    case = request(api + "?view=case&caseId=case-revoked", viewer)
    require([row["id"] for row in case["decisions"]] == [old_id] and
            {row["decision_id"] for row in case["activity"]} == {old_id} and "report" not in case,
            "Case history was not limited to the requested case.")
    outsider = request(api + f"?view=decisions&before={history['next']}", tokens["other-manager"])
    require(not outsider["decisions"], "A different tenant could use a decision cursor.")
    request(api + "?view=case", viewer, expected=422)
    request(api + "?view=unknown", viewer, expected=422)
    request(api + "?view=activity", {}, expected=401)
    require(len(writes) == provider_calls, "Browsing business history called the provider.")
