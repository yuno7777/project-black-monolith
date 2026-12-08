import os
import shutil

import pytest
from src.events import EventContext
from src.main import build_proxy


@pytest.mark.parametrize("backend", ["hash", "semantic"])
def test_scoped_retrieval_and_restore(tmp_path, monkeypatch, backend):
    if backend == "semantic" and os.getenv("MONOLITH_TEST_SEMANTIC") != "1":
        pytest.skip("set MONOLITH_TEST_SEMANTIC=1 for local MiniLM")
    volume = tmp_path / "corpus"
    monkeypatch.setenv("MONOLITH_CHROMA_PATH", str(volume))
    monkeypatch.setenv("MONOLITH_DETECTOR_STATE_PATH", str(tmp_path / "state"))
    monkeypatch.setenv("MONOLITH_EVENT_OUTBOX_PATH", str(tmp_path / "events"))
    monkeypatch.setenv("MONOLITH_EMBEDDING", backend)
    monkeypatch.setenv("MONOLITH_TENANT_ID", "acme")
    monkeypatch.setenv("MONOLITH_SOURCE_ACCESS", "false")
    proxy = build_proxy()
    proxy.upsert_documents([("old", "customer support policy")])
    monkeypatch.setenv("MONOLITH_SOURCE_ACCESS", "true")
    proxy = build_proxy()
    ctx = EventContext(tenant_id="acme", agent_id="assistant", session_id="active", workload_authenticated=True)
    proxy.upsert_documents([("private", "salary forecast")], "finance")
    proxy.upsert_documents([("public", "customer service handbook")], "support")
    with pytest.raises(ValueError):
        proxy.upsert_documents([("old", "replacement")], "support")
    with pytest.raises(ValueError):
        proxy.migrate_source(["private"], "support")
    with monkeypatch.context() as guard:
        guard.setattr(proxy.collection, "query", lambda **kw: pytest.fail("ranked without grants"))
        assert not proxy.retrieve("salary forecast", 1, ctx)["results"]
    proxy.source_policy.set("acme", "assistant", "support", True)
    assert [r["id"] for r in proxy.retrieve("salary forecast", 5, ctx)["results"]] == ["public"]
    for other in [EventContext(tenant_id="other", agent_id="assistant", session_id="active", workload_authenticated=True),
                  EventContext(tenant_id="acme", agent_id="assistant", session_id="active")]:
        assert not proxy.retrieve("salary forecast", 1, other)["results"]
    proxy.migrate_source(["old"], "support")
    assert {r["id"] for r in proxy.retrieve("customer", 5, ctx)["results"]} == {"old", "public"}
    proxy.source_policy.set("acme", "assistant", "support", False)
    assert not proxy.retrieve("customer", 5, ctx)["results"]
    proxy.source_policy.set("acme", "assistant", "finance", True)
    from src.source_access import SourceAccess
    backup = tmp_path / "policy-backup.db"
    shutil.copy2(volume / "source-policy.sqlite3", backup)
    assert SourceAccess(backup).grants("acme") == [("assistant", "finance")]
    monkeypatch.setenv("MONOLITH_SOURCE_ACCESS", "false")
    restarted = build_proxy()
    assert [r["id"] for r in restarted.retrieve("salary forecast", 5, ctx)["results"]] == ["private"]


def test_admin_source_routes_authenticate_and_bind_tenant(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from src import main

    monkeypatch.setenv("MONOLITH_CHROMA_PATH", str(tmp_path / "corpus"))
    monkeypatch.setenv("MONOLITH_DETECTOR_STATE_PATH", str(tmp_path / "state"))
    monkeypatch.setenv("MONOLITH_EVENT_OUTBOX_PATH", str(tmp_path / "events"))
    monkeypatch.setenv("MONOLITH_TENANT_ID", "acme")
    monkeypatch.setenv("MONOLITH_SOURCE_ACCESS", "true")
    monkeypatch.setenv("MONOLITH_ADMIN_TOKEN", "module-administrator-test")
    monkeypatch.delenv("MONOLITH_WORKLOAD_GRANTS_JSON", raising=False)
    admin = {"authorization": "Bearer module-administrator-test", "x-monolith-tenant-id": "acme"}
    with TestClient(main.app) as client:
        route = "/admin/source-access"
        assert client.get(route).status_code == 401
        assert client.get(route, headers=admin | {"x-monolith-tenant-id": "other"}).status_code == 403
        grant = {"agent": "support", "source": "manual", "allowed": True}
        assert client.post(route, headers=admin, json=grant | {"expected_allowed": False}).status_code == 200
        stale = client.post(route, headers=admin, json=grant | {"allowed": False, "expected_allowed": False})
        assert stale.status_code == 409
        assert client.get(route, headers=admin).json()["grants"] == [{"agent": "support", "source": "manual"}]
        assert client.post("/retrieve", headers={"x-monolith-agent-id": "support"},
                           json={"query": "private text"}).status_code == 401
        assert client.post(route, headers=admin, json=grant | {"allowed": False, "expected_allowed": True}).status_code == 200
        assert client.get(route, headers=admin).json()["grants"] == []


def test_competing_source_changes_apply_one_current_preview(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    from src.source_access import SourceAccess

    path = tmp_path / "policy.sqlite3"
    SourceAccess(path)

    def grant():
        return SourceAccess(path).set("tenant", "agent", "docs", True, expected_allowed=False)

    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = [pool.submit(grant) for _ in range(2)]
        assert sorted(attempt.result() for attempt in attempts) == [False, True]
    assert SourceAccess(path).grants("tenant") == [("agent", "docs")]


def test_temporary_grants_expire_and_legacy_reader_never_sees_them(tmp_path, monkeypatch):
    import sqlite3
    from contextlib import closing

    from src.source_access import SourceAccess

    path = tmp_path / "policy.sqlite3"
    # Start with a database written by the prior release.
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("create table grants (tenant text,agent text,source text, primary key (tenant,agent,source))")
        db.execute("insert into grants values ('tenant','agent','docs'), ('other','agent','docs')")
    accesses = SourceAccess(path)
    monkeypatch.setattr("src.source_access.time", lambda: 100)
    assert accesses.set("tenant", "agent", "docs", True, expires_at=200, expected_allowed=True, expected_expires_at=None)
    assert accesses.active_grants("tenant") == [("agent", "docs", 200)]
    assert accesses.grants("other") == [("agent", "docs")]
    assert not accesses.set("tenant", "agent", "docs", True, expires_at=300, expected_allowed=True, expected_expires_at=100)
    assert accesses.set("tenant", "agent", "docs", True, expected_allowed=True)
    assert accesses.active_grants("tenant") == [("agent", "docs", 200)]
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("select source from grants where tenant='tenant'").fetchall() == []
    snapshot = tmp_path / "restore.sqlite3"
    shutil.copy2(path, snapshot)
    monkeypatch.setattr("src.source_access.time", lambda: 200)
    assert not SourceAccess(snapshot).grants("tenant")
    assert not accesses.set("tenant", "agent", "docs", True, expires_at=300, expected_allowed=True, expected_expires_at=200)
    assert not accesses.set("tenant", "agent", "docs", True)
    assert not accesses.grants("tenant")
    assert accesses.set("tenant", "agent", "docs", True, expires_at=None, expected_allowed=False, expected_expires_at=None)
    assert accesses.active_grants("tenant") == [("agent", "docs", None)]
