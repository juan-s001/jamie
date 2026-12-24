"""PostgreSQL persistence adapter (PEP 249 DB-API 2.0) with hash-chained events and 3-valued NULL CHECK."""

from __future__ import annotations

import json
import uuid
from typing import Any, Protocol

from jamie.core.blackboard import GENESIS_HASH, ChainTamperError, canonical_json, compute_entry_hash
from jamie.core.schemas import EventRecord, EventType, utc_now_iso

POSTGRES_SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS events (
    seq            BIGSERIAL PRIMARY KEY,
    event_id       TEXT UNIQUE NOT NULL,
    mission_id     TEXT NOT NULL,
    finding_id     TEXT,
    finding_ver    INTEGER,
    actor          TEXT NOT NULL,
    event_type     TEXT NOT NULL,
    payload_json   TEXT NOT NULL,
    ts_utc         TEXT NOT NULL,
    prev_hash      TEXT NOT NULL,
    entry_hash     TEXT NOT NULL,
    CHECK (
        (finding_id IS NULL AND finding_ver IS NULL)
        OR (finding_id IS NOT NULL AND finding_ver IS NOT NULL AND finding_ver >= 1)
    )
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_finding_ver
    ON events(finding_id, finding_ver) WHERE finding_id IS NOT NULL;
"""


class DBAPICursor(Protocol):
    def execute(self, operation: str, parameters: tuple[Any, ...] = ()) -> Any: ...
    def fetchone(self) -> Any: ...
    def fetchall(self) -> list[Any]: ...


class DBAPIConnection(Protocol):
    def cursor(self) -> DBAPICursor: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...


_SQL_MAX_VER_PG = "SELECT COALESCE(MAX(finding_ver), 0) FROM events WHERE finding_id = %s"
_SQL_MAX_VER_QMARK = "SELECT COALESCE(MAX(finding_ver), 0) FROM events WHERE finding_id = ?"
_SQL_INSERT_PG = (
    "INSERT INTO events "
    "(seq, event_id, mission_id, finding_id, finding_ver, actor, event_type, "
    "payload_json, ts_utc, prev_hash, entry_hash) "
    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
)
_SQL_INSERT_QMARK = (
    "INSERT INTO events "
    "(seq, event_id, mission_id, finding_id, finding_ver, actor, event_type, "
    "payload_json, ts_utc, prev_hash, entry_hash) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)


class PostgresBlackboardAdapter:
    """Zero-dependency DB-API 2.0 PostgreSQL adapter compatible with psycopg / psycopg2."""

    def __init__(self, conn: DBAPIConnection, *, paramstyle: str = "%s") -> None:
        if paramstyle not in ("%s", "?"):
            raise ValueError(f"Unsupported DB-API paramstyle: {paramstyle!r}")
        self._conn = conn
        self._use_qmark = paramstyle == "?"

    def init_schema(self) -> None:
        cur = self._conn.cursor()
        for stmt in POSTGRES_SCHEMA_DDL.strip().split(";"):
            cleaned = stmt.strip()
            if cleaned:
                cur.execute(cleaned)
        self._conn.commit()

    def append_event(
        self,
        *,
        mission_id: str,
        actor: str,
        event_type: EventType,
        payload: dict[str, Any],
        finding_id: str | None = None,
        ts_utc: str | None = None,
    ) -> EventRecord:
        event_id = uuid.uuid4().hex
        ts = ts_utc or utc_now_iso()
        payload_json = canonical_json(payload)
        cur = self._conn.cursor()
        try:
            cur.execute("SELECT seq, entry_hash FROM events ORDER BY seq DESC LIMIT 1")
            row = cur.fetchone()
            prev_hash = str(row[1]) if row is not None else GENESIS_HASH
            next_seq = (int(row[0]) + 1) if row is not None else 1

            finding_ver: int | None = None
            if finding_id is not None:
                if self._use_qmark:
                    cur.execute(_SQL_MAX_VER_QMARK, (finding_id,))
                else:
                    cur.execute(_SQL_MAX_VER_PG, (finding_id,))
                ver_row = cur.fetchone()
                finding_ver = int(ver_row[0]) + 1

            entry_hash = compute_entry_hash(
                prev_hash=prev_hash,
                seq=next_seq,
                event_id=event_id,
                mission_id=mission_id,
                finding_id=finding_id,
                finding_ver=finding_ver,
                actor=actor,
                event_type=event_type.value,
                payload_json=payload_json,
                ts_utc=ts,
            )
            params = (
                next_seq,
                event_id,
                mission_id,
                finding_id,
                finding_ver,
                actor,
                event_type.value,
                payload_json,
                ts,
                prev_hash,
                entry_hash,
            )
            if self._use_qmark:
                cur.execute(_SQL_INSERT_QMARK, params)
            else:
                cur.execute(_SQL_INSERT_PG, params)
            self._conn.commit()
            return EventRecord(
                seq=next_seq,
                event_id=event_id,
                mission_id=mission_id,
                finding_id=finding_id,
                finding_ver=finding_ver,
                actor=actor,
                event_type=event_type,
                payload=json.loads(payload_json),
                ts_utc=ts,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
        except Exception:
            self._conn.rollback()
            raise

    def verify_chain(self) -> int:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT seq, event_id, mission_id, finding_id, finding_ver, actor, event_type, "
            "payload_json, ts_utc, prev_hash, entry_hash FROM events ORDER BY seq ASC"
        )
        rows = cur.fetchall()
        expected_prev = GENESIS_HASH
        for r in rows:
            seq, eid, mid, fid, fver, actor, etype, pjson, ts, prev_h, entry_h = r
            if prev_h != expected_prev:
                raise ChainTamperError(f"Hash chain broken at seq={seq}: prev_hash mismatch")
            recomputed = compute_entry_hash(
                prev_hash=prev_h,
                seq=int(seq),
                event_id=str(eid),
                mission_id=str(mid),
                finding_id=fid,
                finding_ver=fver,
                actor=str(actor),
                event_type=str(etype),
                payload_json=str(pjson),
                ts_utc=str(ts),
            )
            if recomputed != entry_h:
                raise ChainTamperError(f"Hash chain broken at seq={seq}: entry_hash mismatch")
            expected_prev = str(entry_h)
        return len(rows)
