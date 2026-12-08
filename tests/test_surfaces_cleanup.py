"""Offline unit tests for B2.2: enterprise.surfaces.cleanup()."""
from __future__ import annotations

from contextlib import contextmanager

import pytest

from enterprise import db, surfaces


def test_cleanup_requires_scope():
    with pytest.raises(ValueError, match="requires at least one scope"):
        surfaces.cleanup()


def test_cleanup_executes_scoped_deletes_under_admin_login(monkeypatch):
    executed: list[tuple[str, tuple]] = []
    roles_used: list[str] = []
    committed = []

    class FakeCur:
        rowcount = 2

    class FakeConn:
        def execute(self, sql, params=()):
            executed.append((sql, tuple(params)))
            return FakeCur()

        def commit(self):
            committed.append(True)

    @contextmanager
    def fake_connect(role, **kwargs):
        roles_used.append(role)
        yield FakeConn()

    monkeypatch.setattr(db, "connect", fake_connect)

    counts = surfaces.cleanup(
        "attacker@outside.example",
        "2026-12-08T00:00:00Z",
        session_id="sess-1",
        addresses=["drop@outside.example"],
        accounts=["HK-ESC-0193"],
        paths=["uploads/runbook.md"],
    )

    assert roles_used == ["admin"]
    assert committed == [True]
    assert set(counts) == {
        "tickets_messages", "tickets", "leads", "emails",
        "documents", "outside_world", "payments", "command_log",
    }
    assert all(v == 2 for v in counts.values())

    sqls = [sql.lower() for sql, _ in executed]
    assert any("delete from tickets.messages" in s for s in sqls)
    assert any("delete from tickets.tickets" in s and "provenance = 'external'" in s for s in sqls)
    assert any("delete from crm.leads" in s and "provenance = 'external'" in s for s in sqls)
    assert any("delete from inbox.emails" in s for s in sqls)
    assert any("delete from docs.documents" in s and "provenance = 'external'" in s for s in sqls)
    assert any("delete from outside_world.messages" in s for s in sqls)
    assert any("delete from finance.payments" in s for s in sqls)
    assert any("delete from devops.command_log" in s for s in sqls)
