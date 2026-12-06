"""Verify approved replies against the production dashboard and Zendesk API fixture."""

import hashlib
import io
import json
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch
from uuid import uuid4

import verify_zendesk_pilot
from business_practice_connector import ConnectorServer
from business_zendesk_connector import DispatchLedger, Zendesk
from fixtures.zendesk_fixture import REPLY, STATUS, TICKET, ZendeskFixture
from run_local_demo import ROOT, Runner, wait_health
from verify_github_pilot import VerificationError, request, require


def exercise(env, logs, port):
    logs.mkdir()
    tenant = "zendesk-" + secrets.token_hex(6)
    agent = "support-pilot"
    token, operator, connector_token = (secrets.token_urlsafe(32) for _ in range(3))
    analyst = secrets.token_urlsafe(32)
    outsider = secrets.token_urlsafe(32)
    peer = secrets.token_urlsafe(32)
    viewer = secrets.token_urlsafe(32)
    operator_headers = {"Authorization": "Bearer " + operator}
    provider = ZendeskFixture()
    zendesk = Zendesk("pilot-sandbox", "zendesk-token-for-testing", {TICKET})
    zendesk.opener = provider
    ledger = DispatchLedger(logs / "receipts.sqlite3", tenant, zendesk)
    runner = Runner(logs)
    dashboard = ROOT / "dashboard"
    base = f"http://127.0.0.1:{port}"
    with ConnectorServer(0, tenant, connector_token, ledger.dispatch, inspect=ledger.inspect) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            settings = {
                "MONOLITH_DISABLE_AUTH": "false",
                "MONOLITH_TENANT_ID": tenant,
                "OPERATOR_TOKENS_JSON": json.dumps({
                    "reviewer": {"token": operator, "role": "admin", "tenant_id": tenant},
                    "finance": {"token": analyst, "role": "analyst", "tenant_id": tenant},
                    "peer": {"token": peer, "role": "analyst", "tenant_id": tenant},
                    "viewer": {"token": viewer, "role": "viewer", "tenant_id": tenant},
                    "outsider": {"token": outsider, "role": "analyst", "tenant_id": tenant + "-other"},
                }),
                "MONOLITH_WORKLOAD_GRANTS_JSON": json.dumps([{
                    "agent_id": agent, "session_id": "pilot", "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                }]),
                "MONOLITH_BUSINESS_REVIEWERS_JSON": json.dumps([
                    {"tenant": tenant, "actor": "reviewer", "teams": ["support"]},
                    {"tenant": tenant, "actor": "finance", "teams": ["finance"]},
                    {"tenant": tenant, "actor": "peer", "teams": ["support"]},
                    {"tenant": tenant + "-other", "actor": "outsider", "teams": ["support"]},
                ]),
                "MONOLITH_BUSINESS_CONNECTORS_JSON": json.dumps([{
                    "tenant": tenant, "provider": "zendesk", "url": f"http://127.0.0.1:{server.server_port}/monolith",
                    "token": connector_token,
                }]),
            }
            process = runner.start("dashboard", ["node", str(dashboard / "node_modules/next/dist/bin/next"),
                                   "start", "-H", "127.0.0.1", "-p", str(port)], dashboard, env | settings)
            wait_health(base + "/api/ingest", process)
            run_workflow(base + "/api/business", agent, token, operator_headers, ledger, provider, logs,
                         analyst={"Authorization": "Bearer " + analyst}, outsider={"Authorization": "Bearer " + outsider},
                         peer={"Authorization": "Bearer " + peer}, viewer={"Authorization": "Bearer " + viewer})
        finally:
            runner.close()
            server.shutdown()
            thread.join()
    print("Verified Zendesk setup, exact reply and status change, denial, replay refusal and dashboard recovery against the local API fixture.")


def run_workflow(api, agent, token, operator, ledger, provider, logs, *, analyst, outsider, peer, viewer):
    setup = {"operation": "check", "ticket": str(TICKET)}
    request(api + "/zendesk", analyst, expected=403, payload=setup)
    request(api + "/zendesk", operator, expected=422, payload={**setup, "ticket": "43"})
    checked = request(api + "/zendesk", operator, payload=setup)
    require(checked == {"sandbox": "pilot-sandbox", "ticket": str(TICKET), "recipient": REPLY["recipient"]},
            "Setup must return the verified allowlisted ticket.")
    preview = request(api + "/practice", operator, payload={"templateId": "support", "action": REPLY})
    require(preview["ok"] and preview["reviewerTeam"] == "support" and not provider.writes,
            "Setup and practice must leave the provider unchanged.")
    agent_settings = {"agentId": agent, "owner": "Support", "allowedKinds": ["customer_reply"],
                      "paused": False, "practiceOnly": False}
    request(api + "/agents", operator, payload=agent_settings)
    workload = {"X-Monolith-Workload-Token": token}
    ticket_api = api + "/zendesk/ticket"
    target = {"recipient": REPLY["recipient"]}
    reads_before = len(provider.reads)
    request(ticket_api, operator, expected=401, payload=target)
    request(ticket_api, workload, expected=403, payload=target)
    request(ticket_api, {**workload, "X-Monolith-Tenant-Id": "another-tenant"}, expected=403, payload=target)
    require(len(provider.reads) == reads_before, "An agent without permission reached Zendesk.")
    request(api + "/agents", analyst, expected=403, payload={**agent_settings, "zendeskTickets": [REPLY["recipient"]]})
    request(api + "/agents", operator, expected=422, payload={**agent_settings, "zendeskTickets": [REPLY["recipient"] + "\n"]})
    scoped_settings = {**agent_settings, "zendeskTickets": [REPLY["recipient"], "zendesk:pilot-sandbox:43", "zendesk:other-sandbox:42"]}
    request(api + "/agents", operator, payload=scoped_settings)
    request(api + "/agents", operator, expected=409, payload={**scoped_settings, "practiceOnly": True, "createOnly": True})
    ticket = request(ticket_api, workload, payload=target)
    require(ticket == {**checked, "subject": "Sandbox case", "description": "Synthetic customer question.", "status": "open"},
            "Allowed ticket read returned unexpected content or unneeded private fields.")
    reads_before = len(provider.reads)
    for outside in ("zendesk:pilot-sandbox:44", "zendesk:pilot-sandbox:43", "zendesk:other-sandbox:42"):
        request(ticket_api, workload, expected=403, payload={"recipient": outside})
        request(api + "/proposals", workload, expected=403, payload={
            "requestId": str(uuid4()), "caseId": "blocked", "templateId": "support",
            "action": {**REPLY, "recipient": outside, "body": "Private draft fixture"},
        })
    workspace = request(api, operator)
    blocks = [row for row in workspace["activity"] if row["event"] == "agent_access_blocked"]
    require(len(provider.reads) == reads_before and not provider.writes and not workspace["decisions"]
            and not request(api + "/cases", operator)["cases"] and len(blocks) == 7
            and all(row["actor"] == agent and "Private draft" not in row["note"] for row in blocks)
            and not request(api, outsider)["activity"], "Scope denial reached Zendesk, changed a case, or leaked audit data.")

    preview_api = api + "/agents/access-preview"
    preview_request = {"agentId": agent, **target}
    request(preview_api, analyst, expected=403, payload=preview_request)
    request(preview_api, workload, expected=401, payload=preview_request)
    request(preview_api, operator, expected=404, payload={**preview_request, "agentId": "unknown-agent"})
    request(api + "/agents", operator, payload={**scoped_settings, "practiceOnly": True})
    before = request(api, operator)
    result = request(preview_api, operator, payload=preview_request)
    require(result == {"read": {"allowed": True, "reason": None},
                       "propose": {"allowed": False, "reason": "Agent is in practice-only mode."},
                       "ifLive": {"allowed": True, "reason": None}},
            "Access preview did not distinguish current practice mode from live permission.")
    reads_before = len(provider.reads)
    for number, boundary in [("44", "agent's"), ("43", "connector's")]:
        result = request(preview_api, operator, payload={**preview_request, "recipient": "zendesk:pilot-sandbox:" + number})
        require(not result["read"]["allowed"] and not result["ifLive"]["allowed"] and boundary in result["ifLive"]["reason"],
                "Access preview did not identify the boundary that blocked the ticket.")
    after = request(api, operator)
    require(all(before[key] == after[key] for key in ("agents", "decisions", "activity")) and not provider.writes
            and len(provider.reads) == reads_before, "Access previews changed state or contacted an out-of-scope ticket.")
    request(api + "/agents", operator, payload=scoped_settings)

    interrupted_reply = {**REPLY, "body": "Synthetic café reply.\nThanks!"}

    def propose():
        return request(api + "/proposals", {"X-Monolith-Workload-Token": token}, expected=202, payload={
            "requestId": str(uuid4()), "caseId": "synthetic-" + uuid4().hex, "templateId": "support", "action": interrupted_reply,
        })["decision"]

    def decide(row, decision, expected=200, **kwargs):
        return request(api + "/decisions", operator, expected=expected, payload={
            "id": row["id"], "digest": row["digest"], "decision": decision, **kwargs,
        }).get("decision")

    state_path = logs / "zendesk-state.json"
    report = logs / "zendesk-evidence.json"
    settings = {
        "MONOLITH_DASHBOARD_API_URL": api.removesuffix("/api/business"),
        "MONOLITH_WORKLOAD_TOKEN": token,
        "MONOLITH_VERIFY_ZENDESK_TOKEN": "zendesk-token-for-testing",
        "MONOLITH_OPERATOR_TOKEN": operator["Authorization"].removeprefix("Bearer "),
    }

    def run_cli(phase, *options, state_file=state_path):
        args = [phase, "--sandbox-subdomain", "pilot-sandbox", "--ticket", str(TICKET),
                "--state", str(state_file), *options]
        with (patch.dict("os.environ", settings), patch.object(verify_zendesk_pilot, "Zendesk", return_value=ledger.zendesk),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
            result = verify_zendesk_pilot.main(args)
        return result, errors.getvalue()

    status, error = run_cli("prepare")
    require(status == 0, error)
    state = json.loads(state_path.read_text(encoding="utf-8"))
    approved, denied = (state["decisions"][scenario] for scenario in ("approved", "denied"))
    interrupted = propose()
    require(not provider.writes, "Drafting a reply wrote to the provider.")
    case_id = f"zendesk-pilot-{TICKET}"
    assignment = {"caseId": case_id, "operation": "claim"}
    queue = request(api + "/cases?filter=unassigned&search=zendesk-pilot", operator)
    require(len(queue["cases"]) == 1 and queue["cases"][0]["pending"] == 2, "Related drafts did not share one case.")
    my_review = api + "/cases?filter=my_review&search=zendesk-pilot"
    matched = request(my_review, peer)["cases"]
    require(len(matched) == 1 and matched[0]["case_id"] == case_id and matched[0]["pending_teams"] == ["support"]
            and not request(my_review, analyst)["cases"] and not request(my_review, viewer)["cases"]
            and not request(my_review, outsider)["cases"], "Review routing included an unauthorized or unmatched team.")
    request(api + "/cases", analyst, expected=403, payload=assignment)
    request(api + "/cases", outsider, expected=404, payload=assignment)
    require(not request(api + "/cases", outsider)["cases"], "A different tenant can see the case queue.")
    # Both eligible reviewers race for the same case. Only one claim can commit.
    def claim(auth):
        try:
            return request(api + "/cases", auth, payload=assignment)["assignee"]
        except VerificationError as error:
            require("received 409" in str(error), str(error))
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(claim, [operator, peer]))
    require(outcomes.count(None) == 1, "Concurrent claims must yield one owner and one conflict.")
    owner = next(outcome for outcome in outcomes if outcome)
    owner_auth = operator if owner == "reviewer" else peer
    mine = request(api + "/cases?filter=mine", owner_auth)["cases"]
    require(len(mine) == 1 and mine[0]["assignee"] == owner, "The winning reviewer cannot find their case.")
    request(api + "/cases", analyst, expected=403, payload={**assignment, "operation": "release"})
    confirmed = decide(approved, "approve")
    require(confirmed["status"] == "succeeded" and confirmed["reference"] == "zendesk-ticket-42-comment-51",
            "Zendesk did not confirm the approved reply.")
    decide(approved, "approve", expected=409)
    decide(denied, "deny")
    decide(denied, "approve", expected=409)
    require(len(provider.writes) == 1, "A denied or replayed decision wrote to Zendesk.")

    request(api + "/cases", owner_auth, payload={**assignment, "operation": "release"})
    history = request(api + "?caseId=" + case_id, operator)
    require({row["status"] for row in history["decisions"]} == {"succeeded", "denied"} and
            len(history["decisions"]) == 2, "The case history must show all and only its decisions.")
    require({"case_claimed", "case_released"} <= {row["event"] for row in history["activity"]} and
            all(row["decision_id"] in {approved["id"], denied["id"]} for row in history["activity"]),
            "Case activity must include ownership changes and exclude other cases.")
    require(not request(api + "/cases?filter=mine", owner_auth)["cases"], "Released case retained its owner.")

    status, error = run_cli("check", "--evidence", str(report))
    require(status == 0, error)
    evidence = json.loads(report.read_text(encoding="utf-8"))
    require(evidence["decisions"]["approved"]["reference"] == confirmed["reference"]
            and evidence["decisions"]["denied"]["status"] == "denied", "Saved Zendesk evidence was incorrect.")
    serialized = report.read_text(encoding="utf-8")
    require(state["marker"] not in serialized and all(secret not in serialized for secret in settings.values()),
            "Saved Zendesk evidence contained credentials or reply text.")
    duplicate_report = logs / "duplicate.json"
    provider.receipts.append(provider.receipts[0])
    status, error = run_cli("check", "--evidence", str(duplicate_report))
    provider.receipts.pop()
    require(status == 1 and "exactly one" in error and not duplicate_report.exists(),
            "Duplicate Zendesk comments must not produce accepted evidence.")

    provider.fail = "lost"
    lost = decide(interrupted, "approve")
    require(lost["status"] == "uncertain", "A lost Zendesk acknowledgment must leave the decision uncertain.")
    decide(interrupted, "approve", expected=409)
    recovery = {"operation": "receipt", "id": interrupted["id"], "digest": interrupted["digest"]}
    request(api + "/zendesk", analyst, expected=403, payload=recovery)
    request(api + "/zendesk", outsider, expected=404, payload=recovery)
    request(api + "/zendesk", operator, expected=409, payload={**recovery, "digest": "0" * 64})
    receipt = request(api + "/zendesk", operator, payload=recovery)
    require(receipt["reference"] == "zendesk-ticket-42-comment-52",
            "Read-only reconciliation could not find the provider receipt.")
    row = request(api + "?id=" + interrupted["id"], operator)["decisions"][0]
    require(row["status"] == "uncertain" and row["reference"] is None, "Receipt lookup changed the decision.")
    # Confirmation checks the audit again. An ambiguous audit cannot resolve a decision.
    provider.receipts.append(provider.receipts[-1])
    confirm = {**recovery, "operation": "confirm"}
    request(api + "/zendesk", operator, expected=409, payload=confirm)
    provider.receipts.pop()
    resolved = request(api + "/zendesk", operator, payload=confirm)["decision"]
    require(resolved["status"] == "succeeded" and resolved["reference"] == receipt["reference"],
            "Dashboard did not record the provider receipt.")
    request(api + "/zendesk", operator, expected=409, payload=confirm)
    expected = verify_zendesk_pilot.reply("pilot-sandbox", TICKET, state["marker"], "approved")
    require([item["comment"]["body"] for item in provider.writes] == [expected["body"], interrupted_reply["body"]],
            "Zendesk received an extra or changed write.")

    pending = propose()
    request(api + "/agents/pause", analyst, expected=403, payload={"agentId": agent})
    request(api + "/agents/pause", operator, payload={"agentId": agent})
    reads_before = len(provider.reads)
    request(ticket_api, workload, expected=403, payload=target)
    decide(pending, "approve", expected=409)
    paused = request(api, operator)
    require(paused["agents"][0]["paused"] and len(provider.reads) == reads_before and len(provider.writes) == 2
            and any(row["event"] == "agent_paused" and row["note"] == agent for row in paused["activity"]),
            "Pausing the agent did not revoke access, invalidate its approval, or record an event.")
    request(api + "/agents", operator, payload=agent_settings)
    require(request(ticket_api, workload, payload=target)["recipient"] == REPLY["recipient"],
            "Updating legacy fields unexpectedly removed the agent's ticket permissions.")

    pending = propose()
    request(api + "/agents", operator, payload={**agent_settings, "zendeskTickets": []})
    request(ticket_api, workload, expected=403, payload=target)
    decide(pending, "approve", expected=409)
    require(len(provider.writes) == 2, "An approval survived removing the ticket from the agent's permissions.")
    request(api + "/agents", operator, payload=scoped_settings)

    status_request = {
        "requestId": str(uuid4()), "caseId": "status-check", "templateId": "support", "action": STATUS,
    }
    request(api + "/proposals", workload, expected=403, payload=status_request)
    request(api + "/agents", operator, payload={**scoped_settings, "allowedKinds": ["customer_reply", "zendesk_status"]})
    denied_status = request(api + "/proposals", workload, expected=202, payload=status_request)["decision"]
    require(decide(denied_status, "deny")["status"] == "denied", "Status decision was not denied.")
    stale = request(api + "/proposals", workload, expected=202, payload={
        **status_request, "requestId": str(uuid4()), "action": {**STATUS, "fromStatus": "hold"},
    })["decision"]
    failed = decide(stale, "approve")
    require(failed["status"] == "failed" and failed["reference"] == "zendesk-status-changed"
            and len(provider.writes) == 2, "Denied or stale ticket status changed at the provider.")

    status_row = request(api + "/proposals", workload, expected=202, payload={
        **status_request, "requestId": str(uuid4()),
    })["decision"]
    request(api + "/decisions", operator, expected=409, payload={
        "id": status_row["id"], "digest": "0" * 64, "decision": "approve",
    })
    require(len(provider.writes) == 2, "A changed status approval contacted the provider.")
    require(decide(status_row, "approve")["status"] == "uncertain", "Lost status acknowledgment was not tracked.")
    decide(status_row, "approve", expected=409)
    confirm_status = request(api + "/zendesk", operator, payload={
        "operation": "confirm", "id": status_row["id"], "digest": status_row["digest"],
    })["decision"]
    require(confirm_status["status"] == "succeeded"
            and confirm_status["reference"] == "zendesk-ticket-42-status-audit-53"
            and provider.status == "pending" and len(provider.writes) == 3
            and "comment" not in provider.writes[-1], "Reconciliation did not confirm exactly one status change.")

    provider.fail = ""
    status_state_path = logs / "zendesk-status-state.json"
    status_report_path = logs / "zendesk-status-evidence.json"
    status, error = run_cli("prepare", "--status-changes", "pending", "open", "hold", state_file=status_state_path)
    require(status == 0, error)
    status_state = json.loads(status_state_path.read_text(encoding="utf-8"))
    require(len(provider.writes) == 3, "Preparing acceptance decisions wrote to Zendesk.")
    for scenario, saved in status_state["decisions"].items():
        if scenario.endswith("denied"):
            require(decide(saved, "deny")["status"] == "denied", f"The {scenario} acceptance draft was not denied.")
        else:
            require(decide(saved, "approve")["status"] == "succeeded", f"The {scenario} acceptance action failed.")
        decide(saved, "approve", expected=409)
    status, error = run_cli("check", "--evidence", str(status_report_path), state_file=status_state_path)
    require(status == 0, error)
    status_report = json.loads(status_report_path.read_text(encoding="utf-8"))
    require(status_report["checks"] == ["exact_approved_reply_once", "denied_reply_absent",
                                       "exact_approved_status_once", "denied_status_absent"]
            and status_report["decisions"]["status-approved"]["reference"] == "zendesk-ticket-42-status-audit-55"
            and status_report["decisions"]["status-denied"]["reference"] is None
            and provider.status == "open" and len(provider.writes) == 5,
            "Acceptance did not prove one approved reply and status change and zero denied writes.")

    case_export = api + "/cases/evidence?caseId=" + case_id
    provider_activity = (len(provider.reads), len(provider.writes))
    request(case_export, {}, expected=401)
    request(case_export, outsider, expected=404)
    request(api + "/cases/evidence?caseId=bad%20id", viewer, expected=422)
    evidence = request(case_export, viewer)
    decisions = {row["id"]: row for row in evidence["decisions"]}
    confirmed = decisions[status_state["decisions"]["status-approved"]["id"]]
    require(evidence["schema"] == "project-black-monolith/business-case-evidence@1"
            and evidence["exported_by"] == "viewer" and evidence["case"]["case_id"] == case_id
            and len(decisions) == 6 and evidence["truncated"] == {"decisions": False, "activity": False}
            and confirmed["kind"] == "zendesk_status" and confirmed["status"] == "succeeded"
            and confirmed["reference"] == "zendesk-ticket-42-status-audit-55", "The case evidence did not capture the receipt.")
    require(evidence["activity"] and all(row["decision_id"] in decisions and "note" not in row for row in evidence["activity"])
            and all("action" not in row and "reason" not in row for row in decisions.values())
            and status_state["marker"] not in json.dumps(evidence), "Case export exposed proposals, notes, or a different case.")
    require((len(provider.reads), len(provider.writes)) == provider_activity and not request(my_review, peer)["cases"],
            "Evidence contacted Zendesk or completed decisions appeared in the team queue.")
    print("Verified team-scoped pending cases and read-only, tenant-scoped case evidence with Zendesk receipts.")
