"""Tests for P3.1 EventDrivenDaemon and PostgresBlackboardAdapter."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import pytest

from jamie.core.blackboard import Blackboard, ChainTamperError
from jamie.core.postgres_adapter import POSTGRES_SCHEMA_DDL, PostgresBlackboardAdapter
from jamie.core.schemas import EventRecord, EventType
from jamie.runtime.daemon import EventDrivenDaemon


def test_event_driven_daemon_dispatches_and_advances_cursor(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "daemon.db")
    seen: list[str] = []

    daemon = EventDrivenDaemon(bb, mission_id="m-daemon", poll_interval_s=0.01)

    async def _on_created(ev: EventRecord) -> None:
        seen.append(f"{ev.seq}:{ev.event_type.value}")

    daemon.subscribe(EventType.MISSION_CREATED, _on_created)

    bb.append_event(mission_id="m-daemon", actor="cli", event_type=EventType.MISSION_CREATED, payload={"tier": 2})
    bb.append_event(mission_id="m-daemon", actor="oracle.verification", event_type=EventType.ORACLE_PASSED, payload={"ok": True})

    stats = asyncio.run(daemon.run(max_cycles=2))
    assert seen == ["1:MISSION_CREATED"]
    assert stats.last_seq == 2
    assert stats.events_dispatched == 1
    assert stats.handler_errors == 0
    bb.close()


def test_postgres_adapter_dbapi_append_and_verify_chain() -> None:
    assert "finding_ver IS NOT NULL AND finding_ver >= 1" in POSTGRES_SCHEMA_DDL

    # Exercise PostgresBlackboardAdapter against an in-memory DB-API 2.0 connection using '?' paramstyle
    conn = sqlite3.connect(":memory:")
    conn.execute(
        """
        CREATE TABLE events (
            seq INTEGER PRIMARY KEY,
            event_id TEXT UNIQUE NOT NULL,
            mission_id TEXT NOT NULL,
            finding_id TEXT,
            finding_ver INTEGER,
            actor TEXT NOT NULL,
            event_type TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            ts_utc TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        )
        """
    )
    adapter = PostgresBlackboardAdapter(conn, paramstyle="?")
    ev1 = adapter.append_event(mission_id="m-pg", actor="cli", event_type=EventType.MISSION_CREATED, payload={"tier": 3})
    ev2 = adapter.append_event(
        mission_id="m-pg",
        actor="orch",
        event_type=EventType.ORACLE_PASSED,
        payload={"ok": True},
        finding_id="f-pg-1",
    )
    assert ev1.seq == 1
    assert ev2.finding_ver == 1
    assert adapter.verify_chain() == 2

    conn.execute("UPDATE events SET payload_json = '{\"bad\":1}' WHERE seq = 2")
    conn.commit()
    with pytest.raises(ChainTamperError):
        adapter.verify_chain()
    conn.close()
