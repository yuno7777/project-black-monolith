"""Durable document-source permissions for a customer-hosted VectorAnchor."""
import sqlite3
from contextlib import closing
from pathlib import Path


class SourceAccess:
    def __init__(self, path: Path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS grants (tenant TEXT, agent TEXT, source TEXT, "
                       "PRIMARY KEY (tenant, agent, source))")

    def grants(self, tenant: str, agent: str | None = None) -> list[tuple[str, str]]:
        query = "SELECT agent, source FROM grants WHERE tenant=?"
        params = [tenant]
        if agent is not None:
            query += " AND agent=?"
            params.append(agent)
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute(query + " ORDER BY agent, source", params).fetchall()

    def set(
        self, tenant: str, agent: str, source: str, allowed: bool, *, expected_allowed: bool | None = None
    ) -> bool:
        key = (tenant, agent, source)
        with closing(sqlite3.connect(self.path)) as db, db:
            if expected_allowed is not None:
                db.execute("BEGIN IMMEDIATE")
                existing = db.execute(
                    "SELECT 1 FROM grants WHERE tenant=? AND agent=? AND source=?", key
                ).fetchone()
                if (existing is not None) != expected_allowed:
                    return False
            if allowed:
                db.execute("INSERT OR IGNORE INTO grants VALUES (?,?,?)", key)
            else:
                db.execute("DELETE FROM grants WHERE tenant=? AND agent=? AND source=?", key)
            return True
