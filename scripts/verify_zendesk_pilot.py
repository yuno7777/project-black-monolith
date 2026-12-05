"""Queue synthetic support drafts and verify their Zendesk sandbox outcomes."""

import argparse
import json
import os
import re
import sys
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from business_practice_connector import RequestError, canonical_uuid
from business_zendesk_connector import (
    ORIGIN_STATUSES,
    TARGET_STATUSES,
    Zendesk,
    audit_reference,
    reply_digest,
)
from monolith_wrap import credential_transport_is_trusted
from verify_github_pilot import VerificationError, request, require, write_evidence

SCENARIOS = {"approved": "Approved sandbox reply.", "denied": "Denied sandbox reply."}
OUTCOMES = {"approved": "succeeded", "denied": "denied", "status-approved": "succeeded", "status-denied": "denied"}


def reply(subdomain: str, ticket: int, marker: str, scenario: str) -> dict:
    return {"kind": "customer_reply", "recipient": f"zendesk:{subdomain}:{ticket}",
            "body": f"{marker} {SCENARIOS[scenario]}"}


def status_actions(subdomain, ticket, before, approved, denied):
    require(before in ORIGIN_STATUSES and approved in TARGET_STATUSES and denied in TARGET_STATUSES
            and len({before, approved, denied}) == 3, "Choose three distinct supported Zendesk statuses.")
    return {scenario: {"kind": "zendesk_status", "recipient": f"zendesk:{subdomain}:{ticket}",
                       "fromStatus": before, "status": target}
            for scenario, target in (("status-approved", approved), ("status-denied", denied))}


def ticket_audits(zendesk, ticket):
    for audit in zendesk.audits(ticket):
        require(isinstance(audit, dict) and audit.get("ticket_id") == ticket,
                "Zendesk returned an audit for a different ticket.")
        events = audit.get("events")
        require(isinstance(events, list) and all(isinstance(event, dict) for event in events),
                "Zendesk returned incomplete audit events.")
        yield audit


def status_audit_id(audit):
    if any(event.get("type") in {"Change", "Create"} and event.get("field_name") in {"status", "custom_status_id"}
           for event in audit["events"]):
        audit_id = audit.get("id")
        require(type(audit_id) is int and audit_id > 0, "Zendesk returned an invalid status audit ID.")
        return audit_id
    return None


def prepare(api, state_path, zendesk, ticket, workload, *, status_changes=None):
    result = zendesk.request(f"/api/v2/tickets/{ticket}.json").get("ticket")
    require(isinstance(result, dict) and result.get("id") == ticket, "The Zendesk test ticket could not be read.")
    marker = "Monolith support pilot " + str(uuid4())
    state = {"subdomain": zendesk.subdomain, "ticket": ticket, "marker": marker, "decisions": {}}
    actions = {scenario: reply(zendesk.subdomain, ticket, marker, scenario) for scenario in SCENARIOS}
    if status_changes is not None:
        before, approved, denied = status_changes
        actions.update(status_actions(zendesk.subdomain, ticket, before, approved, denied))
        require(result.get("status") == before, "The synthetic ticket does not have the required starting status.")
        prior_audits = [status_audit_id(audit) for audit in ticket_audits(zendesk, ticket)]
        state["status_changes"] = {"before": before, "approved": approved, "denied": denied,
                                   "prior_audits": sorted({audit_id for audit_id in prior_audits if audit_id is not None})}
    descriptor = os.open(state_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        try:
            for scenario, action in actions.items():
                payload = {"requestId": str(uuid4()), "caseId": f"zendesk-pilot-{ticket}", "templateId": "support",
                           "action": action}
                decision = request(api + "/proposals", workload, expected=202, payload=payload)["decision"]
                require(decision.get("action") == action and decision.get("status") == "pending"
                        and decision.get("template_id") == "support" and canonical_uuid(decision.get("id"))
                        and re.fullmatch(r"[a-f0-9]{64}", decision.get("digest", "")),
                        "Dashboard did not return the exact pending proposal.")
                state["decisions"][scenario] = {"id": decision["id"], "digest": decision["digest"]}
        finally:
            json.dump(state, output, indent=2)
            output.write("\n")
    return state


def verify(api, state, zendesk, ticket, operator):
    require((state.get("subdomain"), state.get("ticket")) == (zendesk.subdomain, ticket),
            "This state file belongs to a different sandbox or ticket.")
    marker = state["marker"]
    require(marker.startswith("Monolith support pilot ") and canonical_uuid(marker.removeprefix("Monolith support pilot ")),
            "The state file has an invalid test marker.")
    actions = {scenario: reply(zendesk.subdomain, ticket, marker, scenario) for scenario in SCENARIOS}
    if "status_changes" in state:
        changes = state["status_changes"]
        actions.update(status_actions(zendesk.subdomain, ticket, changes["before"], changes["approved"], changes["denied"]))
        require(isinstance(changes["prior_audits"], list)
                and all(type(audit_id) is int and audit_id > 0 for audit_id in changes["prior_audits"]),
                "The state file has invalid prior status audit IDs.")
        prior_audits = set(changes["prior_audits"])
    else:
        prior_audits = None
    require(set(state["decisions"]) == actions.keys(), "The state file is incomplete.")
    decisions = {}
    for scenario, action in actions.items():
        saved = state["decisions"][scenario]
        require(canonical_uuid(saved["id"]), "The state file has an invalid decision ID.")
        url = api + "?" + urllib.parse.urlencode({"id": saved["id"]})
        rows = request(url, operator)["decisions"]
        require(len(rows) == 1 and rows[0].get("id") == saved["id"], "Could not locate the requested decision.")
        row = rows[0]
        require(row.get("status") == OUTCOMES[scenario] and row.get("digest") == saved["digest"]
                and row.get("template_id") == "support" and row.get("case_id") == f"zendesk-pilot-{ticket}"
                and row.get("action") == action and (OUTCOMES[scenario] != "denied" or row.get("reference") is None),
                f"Dashboard outcome or exact action does not match the {scenario} draft.")
        decisions[scenario] = row

    by_decision = {row["id"]: [] for row in decisions.values()}
    require(len(by_decision) == len(decisions), "The state file reuses a decision ID.")
    new_status_audits = []
    marker_count = 0
    for audit in ticket_audits(zendesk, ticket):
        metadata = audit.get("metadata")
        custom = metadata.get("custom") if isinstance(metadata, dict) else None
        decision_id = custom.get("monolith_decision_id") if isinstance(custom, dict) else None
        if isinstance(decision_id, str) and decision_id in by_decision:
            by_decision[decision_id].append(audit)
        if prior_audits is not None:
            audit_id = status_audit_id(audit)
            if audit_id is not None and audit_id not in prior_audits:
                new_status_audits.append(audit_id)
        for event in audit["events"]:
            body = event.get("body")
            if event.get("type") == "Comment" and isinstance(body, str) and marker in body:
                marker_count += 1
    for scenario, row in decisions.items():
        audits = by_decision[row["id"]]
        if OUTCOMES[scenario] == "denied":
            require(not audits, f"The {scenario} decision reached Zendesk.")
        else:
            require(len(audits) == 1, f"Expected exactly one matching audit for the {scenario} decision.")
            action = row["action"]
            reference = audit_reference(audits[0], ticket, action["recipient"], row["id"], reply_digest(action))
            require(reference is not None and reference == row.get("reference"),
                    f"Zendesk did not return the exact {scenario} action or the dashboard receipt differs.")
    require(marker_count == 1, "Expected exactly one synthetic reply on the ticket.")
    checks = ["exact_approved_reply_once", "denied_reply_absent"]
    if prior_audits is not None:
        approved = decisions["status-approved"]
        require(new_status_audits == [by_decision[approved["id"]][0]["id"]],
                "Expected the approved change to be the only new ticket status audit.")
        require(zendesk.read_ticket(ticket).get("status") == approved["action"]["status"],
                "The synthetic ticket does not have the approved status.")
        checks.extend(("exact_approved_status_once", "denied_status_absent"))
    return {
        "format_version": 1, "verified_at": datetime.now(UTC).isoformat(), "sandbox_subdomain": zendesk.subdomain,
        "ticket": ticket, "checks": checks,
        "decisions": {scenario: {**{key: row.get(key) for key in ("id", "digest", "status", "reference", "reviewed_at")},
                                 **({"action": row["action"]} if row["action"]["kind"] == "zendesk_status" else {})}
                      for scenario, row in decisions.items()},
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "check"))
    parser.add_argument("--sandbox-subdomain", required=True)
    parser.add_argument("--ticket", required=True, type=int)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--status-changes", nargs=3, metavar=("FROM", "APPROVED", "DENIED"),
                        help="Prepare two exact ticket status changes alongside the replies.")
    args = parser.parse_args(argv)
    dashboard = os.environ.get("MONOLITH_DASHBOARD_API_URL", "")
    try:
        require(1 <= args.ticket < 10**18, "Supply a dedicated synthetic test ticket ID.")
        require(args.phase == "prepare" or args.status_changes is None, "Supply --status-changes only during prepare.")
        require(credential_transport_is_trusted(dashboard, False) and "?" not in dashboard and "#" not in dashboard,
                "Set MONOLITH_DASHBOARD_API_URL to an HTTPS or loopback dashboard URL.")
        zendesk = Zendesk(args.sandbox_subdomain, os.environ.get("MONOLITH_VERIFY_ZENDESK_TOKEN", ""), {args.ticket})
        api = dashboard.rstrip("/") + "/api/business"
        if args.phase == "prepare":
            credential = os.environ.get("MONOLITH_WORKLOAD_TOKEN")
            require(credential and args.evidence is None, "Prepare needs a workload credential and a new state path.")
            state = prepare(api, args.state, zendesk, args.ticket, {"X-Monolith-Workload-Token": credential},
                            status_changes=args.status_changes)
            for scenario, decision in state["decisions"].items():
                print(f"{scenario}: {decision['id']}")
            print(f"Review the {len(state['decisions'])} proposed actions in the dashboard.")
        else:
            credential = os.environ.get("MONOLITH_OPERATOR_TOKEN")
            require(credential, "Set MONOLITH_OPERATOR_TOKEN to a test reviewer or viewer credential.")
            if args.evidence is not None:
                require(args.evidence.parent.is_dir() and not (args.evidence.exists() or args.evidence.is_symlink()),
                        "Choose a new evidence path in an existing directory.")
            state = json.loads(args.state.read_text(encoding="utf-8"))
            report = verify(api, state, zendesk, args.ticket, {"Authorization": f"Bearer {credential}"})
            if args.evidence is not None:
                write_evidence(args.evidence, report)
            print("PASS: Zendesk contains exactly one approved synthetic reply and zero denied replies.")
            if "status_changes" in state:
                print("PASS: Zendesk contains exactly one approved status change and zero denied status changes.")
    except VerificationError as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, ValueError, LookupError, TypeError, AttributeError, RequestError):
        print("Could not check the sandbox or read and write verification files. Check access and arguments.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
