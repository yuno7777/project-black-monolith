import hashlib
import json
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from business_message_connector import RECEIPT_PROPERTY, DispatchLedger, Jira, Slack, adf
from business_practice_connector import ConnectorServer, canonical_action

TENANT = "pilot"
TOKEN = "local-message-connector-credential"
ISSUE = "OPS-42"
WORKSPACE = "T12345678"
CHANNEL = "C12345678"
JIRA_USER = "jira-account"
SLACK_USER = "U12345678"


class ProviderFixture(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def respond(self, data, status=200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        store = self.server
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/api/auth.test" and self.headers.get("Authorization") == "Bearer xoxb-fixture-secret":
            self.respond({"ok": True, "team_id": store.workspace, "user_id": SLACK_USER})
            return
        if self.path == f"/rest/api/3/issue/{ISSUE}/comment" and self.headers.get("Authorization", "").startswith("Basic "):
            self.server.writes.append(payload)
            identifier = str(len(store.writes))
            comment = {"id": identifier, "body": payload["body"], "author": {"accountId": JIRA_USER}}
            store.comments.append(comment)
            store.properties[identifier] = payload["properties"][0]
            response = comment
        elif self.path == "/api/chat.postMessage" and self.headers.get("Authorization") == "Bearer xoxb-fixture-secret":
            self.server.writes.append(payload)
            message = {"user": SLACK_USER, "ts": f"{int(time.time())}.{len(store.writes):06d}",
                       "text": payload["text"], "metadata": payload["metadata"]}
            store.messages.append(message)
            response = {"ok": True, "channel": payload["channel"], "ts": message["ts"], "message": message}
        else:
            self.respond({}, 403)
            return
        if store.lost:
            self.close_connection = True
        else:
            self.respond(response, 201 if "comment" in self.path else 200)

    def do_GET(self):
        store = self.server
        target = urlsplit(self.path)
        if target.path == "/rest/api/3/myself":
            self.respond({"accountId": JIRA_USER})
        elif target.path == f"/rest/api/3/issue/{ISSUE}/comment":
            start = int(parse_qs(target.query)["startAt"][0])
            self.respond({"startAt": start, "total": len(store.comments), "comments": store.comments[start:start + 1]})
        elif target.path.endswith("/properties/" + RECEIPT_PROPERTY):
            identifier = target.path.split("/")[-3]
            self.respond(store.properties.get(identifier, {}), 200 if identifier in store.properties else 404)
        elif target.path == "/api/conversations.history":
            query = parse_qs(target.query)
            if query.get("channel") != [CHANNEL] or query.get("include_all_metadata") != ["true"]:
                self.respond({"ok": False})
                return
            oldest, latest = int(query["oldest"][0]), int(query["latest"][0])
            if latest - oldest != 600:
                self.respond({"ok": False})
                return
            messages = [m for m in store.messages if oldest < float(m["ts"]) < latest]
            start = int(query.get("cursor", ["0"])[0])
            more = start + 1 < len(messages)
            self.respond({"ok": True, "messages": messages[start:start + 1], "has_more": more,
                          "response_metadata": {"next_cursor": str(start + 1) if more else ""}})
        else:
            self.respond({}, 404)


class MessageConnectorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "dispatch.sqlite"
        self.provider = ThreadingHTTPServer(("127.0.0.1", 0), ProviderFixture)
        self.provider.writes, self.provider.comments, self.provider.messages = [], [], []
        self.provider.properties = {}
        self.provider.workspace = WORKSPACE
        self.provider.lost = False
        self.start(self.provider)

    def start(self, server):
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.03})
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)

    def connector(self, kind):
        adapter = (
            Jira("sandbox", "operator@example.org", "jira-fixture-secret", {ISSUE}) if kind == "jira"
            else Slack(WORKSPACE, "xoxb-fixture-secret", {CHANNEL})
        )
        adapter.http.origin = f"http://127.0.0.1:{self.provider.server_port}"
        ledger = DispatchLedger(self.path, TENANT, adapter)
        connector = ConnectorServer(0, TENANT, TOKEN, ledger.dispatch, inspect=ledger.inspect)
        self.start(connector)
        return connector

    def request(self, server, method, path="/monolith", payload=None):
        headers = {"Authorization": f"Bearer {TOKEN}"}
        if payload is not None:
            headers.update({"Content-Type": "application/json", "Idempotency-Key": payload["id"]})
        with closing(HTTPConnection(*server.server_address, timeout=5)) as client:
            body = json.dumps(payload) if payload is not None else None
            client.request(method, path, body=body, headers=headers)
            response = client.getresponse()
            return response.status, json.loads(response.read())

    def envelope(self, recipient):
        return {"id": str(uuid4()), "tenant": TENANT, "action": {
            "kind": "customer_reply", "recipient": recipient, "body": "Reviewed message — keep exact.",
        }}

    def receipt(self, server, payload, digest=None):
        digest = digest or hashlib.sha256(canonical_action(payload["action"]).encode()).hexdigest()
        return self.request(server, "GET", f"/monolith?operation=receipt&id={payload['id']}&digest={digest}")

    def test_jira_exact_comment_concurrent_claim_and_durable_replay(self):
        connector = self.connector("jira")
        payload = self.envelope(f"jira:sandbox:{ISSUE}")
        self.assertEqual(self.request(connector, "GET", "/monolith?operation=check")[1]["status"], "ready")
        self.assertEqual(len(self.provider.writes), 0)
        with ThreadPoolExecutor(max_workers=4) as pool:
            responses = list(pool.map(lambda _: self.request(connector, "POST", payload=payload), range(4)))
        self.assertTrue(all(status in {200, 503} for status, _ in responses))
        self.assertIn(200, [status for status, _ in responses])
        self.assertEqual(len(self.provider.writes), 1)
        self.assertEqual(self.provider.writes[0]["body"], adf(payload["action"]["body"]))
        reopened = self.connector("jira")
        self.assertEqual(self.request(reopened, "POST", payload=payload)[1]["reference"], f"jira-{ISSUE}-comment-1")
        changed = {**payload, "action": {**payload["action"], "body": "edited"}}
        self.assertEqual(self.request(reopened, "POST", payload=changed)[0], 409)
        self.assertEqual(len(self.provider.writes), 1)

    def test_jira_lost_acknowledgment_recovers_only_one_exact_provider_receipt(self):
        connector = self.connector("jira")
        payload = self.envelope(f"jira:sandbox:{ISSUE}")
        self.provider.lost = True
        self.assertEqual(self.request(connector, "POST", payload=payload)[0], 503)
        self.assertEqual(self.request(self.connector("jira"), "POST", payload=payload)[0], 503)
        self.assertEqual(self.receipt(connector, payload, "0" * 64)[1]["status"], "unresolved")
        self.assertEqual(self.receipt(connector, payload)[1]["reference"], f"jira-{ISSUE}-comment-1")
        duplicate = {**self.provider.comments[0], "id": "2"}
        self.provider.comments.append(duplicate)
        self.provider.properties["2"] = self.provider.properties["1"]
        self.assertEqual(self.receipt(connector, payload)[1]["status"], "unresolved")
        duplicate["author"] = {"accountId": "different-author"}
        self.assertEqual(self.receipt(connector, payload)[1]["reference"], f"jira-{ISSUE}-comment-1")
        self.assertEqual(len(self.provider.writes), 1)

    def test_slack_lost_acknowledgment_recovers_read_only_with_exact_bot_and_message(self):
        connector = self.connector("slack")
        payload = self.envelope(f"slack:{WORKSPACE}:{CHANNEL}")
        self.provider.lost = True
        self.assertEqual(self.request(connector, "POST", payload=payload)[0], 503)
        self.assertEqual(self.request(self.connector("slack"), "POST", payload=payload)[0], 503)
        sent = self.provider.writes[0]
        self.assertEqual((sent["channel"], sent["text"], sent["mrkdwn"]), (CHANNEL, payload["action"]["body"], False))
        timestamp = self.provider.messages[0]["ts"]
        self.assertEqual(self.receipt(connector, payload)[1]["reference"], f"slack-{CHANNEL}-{timestamp}")
        self.provider.messages[0]["text"] = "Edited after sending"
        self.assertEqual(self.receipt(connector, payload)[1]["status"], "unresolved")
        self.assertEqual(len(self.provider.writes), 1)

    def test_slack_confirmation_and_wrong_workspace_or_target_are_fail_closed(self):
        connector = self.connector("slack")
        valid = self.envelope(f"slack:{WORKSPACE}:{CHANNEL}")
        self.provider.workspace = "T00000000"
        self.assertEqual(self.request(connector, "GET", "/monolith?operation=check")[0], 503)
        self.assertEqual(self.request(connector, "POST", payload=valid)[0], 503)
        self.provider.workspace = WORKSPACE
        self.assertEqual(self.request(connector, "POST", payload=valid)[0], 503)
        self.assertEqual(self.request(connector, "POST", payload={**valid, "tenant": "other"})[0], 403)
        for recipient in (f"slack:{WORKSPACE}:C00000000", f"slack:T00000000:{CHANNEL}", f"jira:sandbox:{ISSUE}"):
            self.assertEqual(self.request(connector, "POST", payload=self.envelope(recipient))[0], 403)
        self.assertEqual(len(self.provider.writes), 0)
        fresh = self.envelope(f"slack:{WORKSPACE}:{CHANNEL}")
        result = self.request(connector, "POST", payload=fresh)
        self.assertEqual(result[1]["reference"], f"slack-{CHANNEL}-{self.provider.messages[0]['ts']}")
        self.assertEqual(len(self.provider.writes), 1)
