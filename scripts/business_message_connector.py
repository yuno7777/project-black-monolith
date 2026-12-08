"""Run a private connector for approved Jira comments or Slack channel messages."""

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from pathlib import Path

from business_practice_connector import (
    TOKEN,
    ConnectorServer,
    RequestError,
    canonical_action,
    private_inspection_query,
)

ISSUE = re.compile(r"[A-Z][A-Z0-9]{1,19}-[1-9][0-9]{0,15}")
JIRA_SITE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
SLACK_TEAM = re.compile(r"T[A-Z0-9]{7,30}")
SLACK_CHANNEL = re.compile(r"[CG][A-Z0-9]{7,30}")
SLACK_TIMESTAMP = re.compile(r"[0-9]{1,16}\.[0-9]{6}")
JIRA_COMMENT = re.compile(r"[1-9][0-9]{0,19}")
RECEIPT_PROPERTY = "black-monolith-receipt"
SLACK_EVENT = "black_monolith_receipt"
MAX_RESPONSE = 1024 * 1024
MAX_PAGES = 4


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class ProviderHttp:
    def __init__(self, origin: str, authorization: str):
        self.origin = origin
        self.authorization = authorization
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(self, path: str, payload: dict | None = None, *, missing: bool = False) -> dict:
        headers = {"Accept": "application/json", "Authorization": self.authorization}
        data = None
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        request = urllib.request.Request(self.origin + path, data=data, headers=headers)
        try:
            with self.opener.open(request, timeout=2) as response:
                body = response.read(MAX_RESPONSE + 1)
            if len(body) <= MAX_RESPONSE:
                decoded = json.loads(body)
                if isinstance(decoded, dict):
                    return decoded
        except urllib.error.HTTPError as error:
            status = error.code
            error.close()
            if missing and status == 404:
                return {}
            raise RequestError(503, "Provider outcome could not be verified.") from error
        except (OSError, ValueError, RecursionError, http.client.HTTPException) as error:
            raise RequestError(503, "Provider outcome could not be verified.") from error
        raise RequestError(503, "Provider returned an invalid response.")


def approved_message(action: dict, prefix: str, allowlist: set[str]) -> tuple[str, str]:
    if set(action) != {"kind", "recipient", "body"} or action["kind"] != "customer_reply":
        raise RequestError(422, "This connector accepts standalone approved messages only.")
    recipient, body = action["recipient"], action["body"]
    if not recipient.startswith(prefix) or recipient[len(prefix):] not in allowlist:
        raise RequestError(403, "Target is outside the configured provider allowlist.")
    if body != body.strip() or len(body.encode("utf-8")) > 4000 or re.search(r"[\x00-\x1f\x7f]", body):
        raise RequestError(422, "Use one line of plain text up to 4,000 UTF-8 bytes.")
    return recipient[len(prefix):], body


def adf(body: str) -> dict:
    return {"version": 1, "type": "doc", "content": [
        {"type": "paragraph", "content": [{"type": "text", "text": body}]},
    ]}


class Jira:
    def __init__(self, site: str, account: str, token: str, issues: set[str]):
        if (not JIRA_SITE.fullmatch(site) or not TOKEN.fullmatch(token) or not issues
                or not all(ISSUE.fullmatch(issue) for issue in issues)
                or not re.fullmatch(r"[^\s:@]+@[^\s:@]+", account)):
            raise ValueError("Configure a Jira Cloud site, email, API token, and issue allowlist.")
        self.site, self.issues = site, issues
        encoded = base64.b64encode(f"{account}:{token}".encode()).decode("ascii")
        self.http = ProviderHttp(f"https://{site}.atlassian.net", f"Basic {encoded}")

    def prepare(self, action: dict) -> tuple[str, str]:
        return approved_message(action, f"jira:{self.site}:", self.issues)

    def actor(self) -> str:
        result = self.http.request("/rest/api/3/myself")
        actor = result.get("accountId")
        if not isinstance(actor, str) or not actor or len(actor) > 128:
            raise RequestError(503, "Jira could not verify the configured account.")
        return actor

    def reference(self, comment: dict, issue: str, body: str, actor: str) -> str | None:
        author = comment.get("author")
        identifier = comment.get("id")
        if (comment.get("body") == adf(body) and isinstance(identifier, str) and JIRA_COMMENT.fullmatch(identifier)
                and isinstance(author, dict) and author.get("accountId") == actor):
            return f"jira-{issue}-comment-{identifier}"
        return None

    def send(self, issue: str, body: str, marker: dict) -> str | None:
        actor = self.actor()
        comment = self.http.request(f"/rest/api/3/issue/{issue}/comment", {
            "body": adf(body), "properties": [{"key": RECEIPT_PROPERTY, "value": marker}],
        })
        return self.reference(comment, issue, body, actor)

    def find(self, issue: str, body: str, marker: dict, _claimed_at: int) -> str | None:
        start, candidates = 0, []
        actor = self.actor()
        for _ in range(MAX_PAGES):
            params = urllib.parse.urlencode({"startAt": start, "maxResults": 30, "orderBy": "-created"})
            page = self.http.request(f"/rest/api/3/issue/{issue}/comment?{params}")
            comments, total = page.get("comments"), page.get("total")
            if not isinstance(comments, list) or type(total) is not int or page.get("startAt") != start:
                return None
            for comment in comments:
                if isinstance(comment, dict) and (reference := self.reference(comment, issue, body, actor)):
                    candidates.append((comment["id"], reference))
            if len(candidates) > 8:
                return None
            start += len(comments)
            if start >= total:
                break
            if not comments:
                return None
        else:
            return None
        matches = []
        for identifier, reference in candidates:
            prop = self.http.request(f"/rest/api/3/comment/{identifier}/properties/{RECEIPT_PROPERTY}", missing=True)
            if prop.get("key") == RECEIPT_PROPERTY and prop.get("value") == marker:
                matches.append(reference)
        return matches[0] if len(matches) == 1 else None


class Slack:
    def __init__(self, workspace: str, token: str, channels: set[str]):
        if (not SLACK_TEAM.fullmatch(workspace) or not token.startswith("xoxb-") or not TOKEN.fullmatch(token)
                or not channels or not all(SLACK_CHANNEL.fullmatch(channel) for channel in channels)):
            raise ValueError("Configure a Slack workspace ID, bot token, and channel allowlist.")
        self.workspace, self.channels = workspace, channels
        self.http = ProviderHttp("https://slack.com", f"Bearer {token}")

    def prepare(self, action: dict) -> tuple[str, str]:
        channel, body = approved_message(action, f"slack:{self.workspace}:", self.channels)
        if re.search(r"[&<>]", body):
            raise RequestError(422, "Slack messages must use plain text without &, < or >.")
        return channel, body

    def actor(self) -> str:
        result = self.http.request("/api/auth.test", {})
        actor = result.get("user_id")
        if (result.get("ok") is not True or result.get("team_id") != self.workspace
                or not isinstance(actor, str) or not re.fullmatch(r"[UW][A-Z0-9]{7,30}", actor)):
            raise RequestError(503, "Slack could not verify the configured workspace and bot.")
        return actor

    def reference(self, message: dict, channel: str, body: str, marker: dict, actor: str) -> str | None:
        timestamp = message.get("ts")
        metadata = message.get("metadata")
        if (message.get("user") == actor and message.get("text") == body
                and isinstance(metadata, dict) and metadata.get("event_type") == SLACK_EVENT
                and metadata.get("event_payload") == marker
                and isinstance(timestamp, str) and SLACK_TIMESTAMP.fullmatch(timestamp)):
            return f"slack-{channel}-{timestamp}"
        return None

    def send(self, channel: str, body: str, marker: dict) -> str | None:
        actor = self.actor()
        data = self.http.request("/api/chat.postMessage", {
            "channel": channel, "text": body, "mrkdwn": False, "parse": "none",
            "link_names": False, "unfurl_links": False, "unfurl_media": False,
            "metadata": {"event_type": SLACK_EVENT, "event_payload": marker},
        })
        message = data.get("message")
        if (data.get("ok") is True and data.get("channel") == channel
                and isinstance(message, dict) and data.get("ts") == message.get("ts")):
            return self.reference(message, channel, body, marker, actor)
        return None

    def find(self, channel: str, body: str, marker: dict, claimed_at: int) -> str | None:
        actor = self.actor()
        # Search only around the durable claim, with room for clock skew and provider processing.
        params = {"channel": channel, "include_all_metadata": "true", "limit": "15",
                  "oldest": str(claimed_at - 300), "latest": str(claimed_at + 300)}
        matches = []
        for _ in range(MAX_PAGES):
            data = self.http.request("/api/conversations.history?" + urllib.parse.urlencode(params))
            messages = data.get("messages")
            meta = data.get("response_metadata", {})
            if data.get("ok") is not True or not isinstance(messages, list) or not isinstance(meta, dict):
                return None
            for message in messages:
                if isinstance(message, dict) and (reference := self.reference(message, channel, body, marker, actor)):
                    matches.append(reference)
            if len(matches) > 1:
                return None
            cursor = meta.get("next_cursor", "")
            if cursor == "" and data.get("has_more") is False:
                return matches[0] if matches else None
            if not isinstance(cursor, str) or not cursor or len(cursor) > 512 or cursor == params.get("cursor"):
                return None
            params["cursor"] = cursor
        return None


class DispatchLedger:
    def __init__(self, path: Path, tenant: str, provider: Jira | Slack):
        self.path, self.tenant, self.provider = path, tenant, provider
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(path)) as db:
            db.execute("""create table if not exists message_dispatch (
                tenant text not null, id text not null, digest text not null,
                action text not null, claimed_at integer not null default (unixepoch()),
                reference text, primary key (tenant,id)
            )""")

    def dispatch(self, decision_id: str, action: dict) -> dict:
        destination, body = self.provider.prepare(action)
        content = canonical_action(action)
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        with closing(sqlite3.connect(self.path)) as db, db:
            claimed = db.execute("""insert into message_dispatch (tenant,id,digest,action)
                values (?,?,?,?) on conflict (tenant,id) do nothing""",
                (self.tenant, decision_id, digest, content)).rowcount
            if not claimed:
                previous, reference = db.execute("""select digest,reference from message_dispatch
                    where tenant=? and id=?""", (self.tenant, decision_id)).fetchone()
                if previous != digest:
                    raise RequestError(409, "Decision ID already belongs to a different action.")
                if reference:
                    return {"id": decision_id, "status": "succeeded", "reference": reference}
                raise RequestError(503, "Decision is already claimed. Inspect its provider receipt.")

        marker = {"decision_id": decision_id, "action_sha256": digest}
        reference = self.provider.send(destination, body, marker)
        if not reference:
            raise RequestError(503, "Provider did not confirm the exact message.")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("update message_dispatch set reference=? where tenant=? and id=?",
                       (reference, self.tenant, decision_id))
        return {"id": decision_id, "status": "succeeded", "reference": reference}

    def inspect(self, path: str) -> dict:
        query = private_inspection_query(path)
        context = {"tenant": self.tenant, "protocol": "monolith-private-v1"}
        if query is None:
            self.provider.actor()
            return {**context, "status": "ready"}
        decision_id, digest = query
        result = {**context, "id": decision_id, "digest": digest, "status": "unresolved"}
        uri = self.path.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            prior = db.execute("""select action,reference,claimed_at from message_dispatch
                where tenant=? and id=? and digest=?""", (self.tenant, decision_id, digest)).fetchone()
        if prior:
            action, reference, claimed_at = prior
            target, body = self.provider.prepare(json.loads(action))
            if reference is None:
                marker = {"decision_id": decision_id, "action_sha256": digest}
                reference = self.provider.find(target, body, marker, claimed_at)
            if reference:
                result.update(status="succeeded", reference=reference)
        return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("provider", choices=("jira", "slack"))
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--port", type=int, default=4178)
    parser.add_argument("--allow", action="append", required=True, help="Allow a target ID. Repeat for more targets.")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535.")
    try:
        adapter: Jira | Slack
        if args.provider == "jira":
            adapter = Jira(os.getenv("MONOLITH_JIRA_SITE", ""), os.getenv("MONOLITH_JIRA_EMAIL", ""),
                           os.getenv("MONOLITH_JIRA_API_TOKEN", ""), set(args.allow))
        else:
            adapter = Slack(os.getenv("MONOLITH_SLACK_WORKSPACE", ""), os.getenv("MONOLITH_SLACK_BOT_TOKEN", ""),
                            set(args.allow))
        ledger = DispatchLedger(args.db, args.tenant, adapter)
        with ConnectorServer(args.port, args.tenant, os.getenv("MONOLITH_MESSAGE_CONNECTOR_TOKEN", ""),
                             ledger.dispatch, inspect=ledger.inspect) as server:
            print(f"{args.provider} connector listening at http://127.0.0.1:{args.port}/monolith", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"Message connector: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
