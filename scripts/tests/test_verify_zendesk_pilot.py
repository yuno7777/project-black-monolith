import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify_zendesk_pilot as pilot
from business_zendesk_connector import DispatchLedger, Zendesk, reply_digest
from fixtures.zendesk_fixture import STATUS, TICKET, ZendeskFixture


class ZendeskPilotTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name)
        self.state_path = self.path / "state.json"
        self.fixture = ZendeskFixture()
        self.zendesk = Zendesk("pilot-sandbox", "zendesk-token-for-testing", {TICKET})
        self.zendesk.opener = self.fixture
        self.ledger = DispatchLedger(self.path / "ledger.sqlite3", "test-tenant", self.zendesk)
        self.api = "http://127.0.0.1:3000/api/business"
        self.workload = {"X-Monolith-Workload-Token": "test-workload"}
        self.operator = {"Authorization": "Bearer test-reviewer"}
        self.rows = {}
        self.enterContext(patch.object(pilot, "request", side_effect=self.dashboard))

    def dashboard(self, url, headers, *, expected=200, payload=None):
        if url == self.api + "/proposals":
            self.assertEqual(headers, self.workload)
            self.assertEqual(expected, 202)
            row = {"id": str(uuid4()), "action": payload["action"], "digest": reply_digest(payload["action"]),
                   "status": "pending", "template_id": payload["templateId"], "case_id": payload["caseId"],
                   "reference": None}
            self.rows[row["id"]] = row
            return {"decision": row}
        self.assertEqual(headers, self.operator)
        self.assertEqual(expected, 200)
        self.assertIsNone(payload)
        self.assertTrue(url.startswith(self.api + "?"))
        decision_id, = parse_qs(urlsplit(url).query)["id"]
        return {"decisions": [self.rows[decision_id]]}

    def review(self, state):
        self.assertFalse(self.fixture.writes)
        for scenario, saved in state["decisions"].items():
            row = self.rows[saved["id"]]
            if scenario.endswith("denied"):
                row["status"] = "denied"
            else:
                row.update(self.ledger.dispatch(row["id"], row["action"]))

    def prepare(self, status_changes):
        return pilot.prepare(self.api, self.state_path, self.zendesk, TICKET, self.workload,
                             status_changes=status_changes)

    def verify(self, state):
        return pilot.verify(self.api, state, self.zendesk, TICKET, self.operator)

    def status_audit(self, audit_id, before, after, metadata=None):
        return {"id": audit_id, "ticket_id": TICKET, "metadata": {"custom": metadata or {}},
                "events": [{"type": "Change", "field_name": "status", "previous_value": before, "value": after}]}

    def test_legacy_reply_only_prepare_and_evidence(self):
        state = pilot.prepare(self.api, self.state_path, self.zendesk, TICKET, self.workload)
        self.assertEqual(set(state), {"subdomain", "ticket", "marker", "decisions"})
        self.assertEqual(set(state["decisions"]), {"approved", "denied"})
        self.review(state)
        report = self.verify(state)
        self.assertEqual(report["format_version"], 1)
        self.assertEqual(report["checks"], ["exact_approved_reply_once", "denied_reply_absent"])
        self.assertEqual(set(report["decisions"]["approved"]), {"id", "digest", "status", "reference", "reviewed_at"})
        self.assertEqual(len(self.fixture.writes), 1)

    def test_cli_records_exact_status_outcomes_and_ignores_prior_status_audits(self):
        self.fixture.receipts.append(self.status_audit(36, "hold", "open"))
        evidence = self.path / "evidence.json"
        shared = ["--sandbox-subdomain", "pilot-sandbox", "--ticket", str(TICKET), "--state", str(self.state_path)]
        env = {"MONOLITH_DASHBOARD_API_URL": self.api.removesuffix("/api/business"),
               "MONOLITH_WORKLOAD_TOKEN": "test-workload", "MONOLITH_OPERATOR_TOKEN": "test-reviewer"}
        with (patch.dict("os.environ", env, clear=True), patch.object(pilot, "Zendesk", return_value=self.zendesk),
              redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors):
            self.assertEqual(pilot.main(["prepare", *shared, "--status-changes", "open", "pending", "hold"]),
                             0, errors.getvalue())
            state = json.loads(self.state_path.read_text())
            self.assertEqual(state["status_changes"]["prior_audits"], [36])
            self.assertIn("status-denied", output.getvalue())
            self.review(state)
            self.assertEqual(pilot.main(["check", *shared, "--evidence", str(evidence)]), 0, errors.getvalue())
        report = json.loads(evidence.read_text())
        self.assertEqual(report["checks"], ["exact_approved_reply_once", "denied_reply_absent",
                                            "exact_approved_status_once", "denied_status_absent"])
        approved, denied = (report["decisions"][scenario] for scenario in ("status-approved", "status-denied"))
        self.assertEqual(approved["action"], STATUS)
        self.assertEqual(approved["reference"], "zendesk-ticket-42-status-audit-52")
        self.assertEqual(denied["action"], {**STATUS, "status": "hold"})
        self.assertEqual(denied["status"], "denied")
        self.assertIsNone(denied["reference"])
        self.assertEqual([write.get("status") for write in self.fixture.writes], [None, "pending"])

    def test_rejects_untracked_or_denied_audit_and_changed_ticket_status(self):
        state = self.prepare(("open", "pending", "hold"))
        self.review(state)
        denied_id = state["decisions"]["status-denied"]["id"]
        for metadata, message in ((None, "only new ticket status audit"),
                                  ({"monolith_decision_id": denied_id, "monolith_action_sha256": "0" * 64},
                                   "status-denied decision reached Zendesk")):
            with self.subTest(metadata=metadata):
                self.fixture.receipts.append(self.status_audit(53, "open", "hold", metadata))
                with self.assertRaisesRegex(pilot.VerificationError, message):
                    self.verify(state)
                self.fixture.receipts.pop()
        self.fixture.status = "hold"
        with self.assertRaisesRegex(pilot.VerificationError, "does not have the approved status"):
            self.verify(state)
        self.assertEqual(len(self.fixture.writes), 2)

    def test_rejects_wrong_or_duplicate_approved_status_audit(self):
        state = self.prepare(("open", "pending", "hold"))
        self.review(state)
        audit = self.fixture.receipts[-1]
        self.fixture.receipts.append({**audit, "id": 53})
        with self.assertRaisesRegex(pilot.VerificationError, "exactly one matching audit for the status-approved"):
            self.verify(state)
        self.fixture.receipts.pop()
        audit["events"][0]["previous_value"] = "new"
        with self.assertRaisesRegex(pilot.VerificationError, "exact status-approved action"):
            self.verify(state)

    def test_prepare_refuses_wrong_current_status_or_indistinguishable_targets(self):
        with self.assertRaisesRegex(pilot.VerificationError, "required starting status"):
            self.prepare(("new", "pending", "hold"))
        with self.assertRaisesRegex(pilot.VerificationError, "three distinct supported Zendesk statuses"):
            self.prepare(("open", "pending", "pending"))
        self.assertFalse(self.rows)
        self.assertFalse(self.state_path.exists())
