"""Measure the connector's exact HTTP requests against a local Zendesk API fixture."""

import io
import json
import urllib.error
from urllib.parse import parse_qs, urlsplit

TICKET = 42
REPLY = {"kind": "customer_reply", "recipient": "zendesk:pilot-sandbox:42", "body": "Synthetic reply.\nThanks!"}
STATUS = {"kind": "zendesk_status", "recipient": REPLY["recipient"], "fromStatus": "open", "status": "pending"}


class ZendeskFixture:
    def __init__(self):
        self.writes = []
        self.reads = []
        self.receipts = []
        self.status = "open"
        self.fail = ""
        self.block = None

    def open(self, request, timeout):
        assert timeout == 2
        parsed = urlsplit(request.full_url)
        assert parsed.scheme == "https" and parsed.netloc == "pilot-sandbox.zendesk.com"
        assert parsed.path in ("/api/v2/tickets/42.json", "/api/v2/tickets/42/audits")
        assert request.get_header("Authorization") == "Bearer zendesk-token-for-testing"
        if request.method == "PUT":
            if self.fail == "rejected":
                raise urllib.error.HTTPError(request.full_url, 409, "Update conflict", {}, None)
            ticket = json.loads(request.data)["ticket"]
            assert ticket["safe_update"] is True and ticket["updated_stamp"] == "2026-11-22T10:00:00Z"
            self.writes.append(ticket)
            if self.block:
                started, release = self.block
                started.set()
                assert release.wait(5)
            audit_id = 50 + len(self.writes)
            if "status" in ticket:
                previous, self.status = self.status, ticket["status"]
                event = {"type": "Change", "field_name": "status", "previous_value": previous, "value": self.status}
            else:
                event = {"type": "Comment", "id": audit_id, **ticket["comment"]}
                if self.fail == "changed":
                    event["body"] = "Changed by the provider."
            audit = {"id": audit_id, "ticket_id": TICKET, "metadata": {"custom": ticket["metadata"]}, "events": [event]}
            self.receipts.append(audit)
            if self.fail == "lost":
                raise TimeoutError("lost response")
            response = {"audit": audit}
        elif parsed.path.endswith("/audits"):
            if parse_qs(parsed.query).get("page[after]") == ["next fixture page"]:
                response = {"audits": self.receipts, "meta": {"has_more": False}}
            else:
                response = {"audits": [], "meta": {"has_more": True, "after_cursor": "next fixture page"}}
        else:
            self.reads.append(TICKET)
            response = {"ticket": {"id": TICKET, "updated_at": "2026-11-22T10:00:00Z", "status": self.status,
                                   "subject": "Sandbox case", "description": "Synthetic customer question.",
                                   "requester_id": 999, "tags": ["private-fixture-tag"]}}
        return io.BytesIO(json.dumps(response).encode())
