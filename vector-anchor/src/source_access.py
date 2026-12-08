"""Durable document-source permissions for a customer-hosted VectorAnchor."""

import sqlite3
from contextlib import closing
from pathlib import Path
from time import time

UNSET = object()


class SourceAccess:
    def __init__(self, path: Path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS grants (tenant TEXT, agent TEXT, source TEXT, "
                       "PRIMARY KEY (tenant, agent, source))")
            # A rollback to an older reader must never interpret a timed grant as permanent.
            db.execute("CREATE TABLE IF NOT EXISTS temporary_grants (tenant TEXT, agent TEXT, source TEXT, "
                       "expires_at INTEGER NOT NULL, PRIMARY KEY (tenant, agent, source))")

    def grants(self, tenant: str, agent: str | None = None) -> list[tuple[str, str]]:
        return [(agent_id, source) for agent_id, source, _ in self.active_grants(tenant, agent)]

    def active_grants(self, tenant: str, agent: str | None = None) -> list[tuple[str, str, int | None]]:
        scope = "tenant=:tenant"
        params = {"tenant": tenant, "now": time()}
        if agent is not None:
            scope += " AND agent=:agent"
            params["agent"] = agent
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute(f"""SELECT agent, source, NULL AS expires_at FROM grants g WHERE {scope}
                  AND NOT EXISTS (SELECT 1 FROM temporary_grants t
                    WHERE (t.tenant,t.agent,t.source)=(g.tenant,g.agent,g.source))
                UNION ALL SELECT agent, source, expires_at FROM temporary_grants
                  WHERE {scope} AND expires_at > :now
                ORDER BY agent, source""", params).fetchall()

    def set(
        self, tenant: str, agent: str, source: str, allowed: bool, *,
        expected_allowed: bool | None = None, expires_at: int | None | object = UNSET,
        expected_expires_at: int | None | object = UNSET,
    ) -> bool:
        key = (tenant, agent, source)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = time()
            if (expires_at is not UNSET and expires_at is not None
                    and (not allowed or type(expires_at) is not int or expires_at <= now)):
                raise ValueError("Grant expiry must be in the future and requires allowed access.")
            temporary = db.execute(
                "SELECT expires_at FROM temporary_grants WHERE tenant=? AND agent=? AND source=?", key
            ).fetchone()
            existing_expiry = None
            if temporary is not None:
                existing = temporary[0] > now
                existing_expiry = temporary[0] if existing else None
            else:
                existing = db.execute(
                    "SELECT 1 FROM grants WHERE tenant=? AND agent=? AND source=?", key
                ).fetchone() is not None
            if expected_allowed is not None and existing != expected_allowed:
                return False
            if expected_expires_at is not UNSET and existing_expiry != expected_expires_at:
                return False
            if allowed and expires_at is UNSET and temporary is not None:
                # A legacy retry must not turn a temporary grant into indefinite access.
                return existing
            if not allowed or (expires_at is not UNSET and expires_at is not None):
                db.execute("DELETE FROM grants WHERE tenant=? AND agent=? AND source=?", key)
            if allowed and expires_at is not UNSET and expires_at is not None:
                db.execute("""INSERT INTO temporary_grants VALUES (?,?,?,?)
                    ON CONFLICT (tenant,agent,source) DO UPDATE SET expires_at=excluded.expires_at""",
                    (*key, expires_at))
            else:
                db.execute("DELETE FROM temporary_grants WHERE tenant=? AND agent=? AND source=?", key)
                if allowed:
                    db.execute("INSERT OR IGNORE INTO grants VALUES (?,?,?)", key)
            return True
