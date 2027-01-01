"""Event-sourced SQLite WAL Blackboard with SHA-256 hash-chained audit ledger and task leases."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from jamie.core.schemas import EventRecord, EventType, NegativeFact, utc_now_iso

GENESIS_HASH = "0" * 64

_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
PRAGMA synchronous=FULL;

CREATE TABLE IF NOT EXISTS events (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id       TEXT NOT NULL UNIQUE,
    mission_id     TEXT NOT NULL,
    finding_id     TEXT,
    finding_ver    INTEGER,
    actor          TEXT NOT NULL,
    event_type     TEXT NOT NULL,
    payload_json   TEXT NOT NULL,
    ts_utc         TEXT NOT NULL,
    prev_hash      TEXT NOT NULL,
    entry_hash     TEXT NOT NULL UNIQUE,
    writer_mac     TEXT,
    UNIQUE (finding_id, finding_ver),
    CHECK (
        (finding_id IS NULL AND finding_ver IS NULL)
        OR (finding_id IS NOT NULL AND finding_ver IS NOT NULL AND finding_ver >= 1)
    )
);

CREATE TABLE IF NOT EXISTS leases (
    task_key       TEXT PRIMARY KEY,
    holder_agent   TEXT NOT NULL,
    lease_token    TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_mission_seq ON events(mission_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_finding_ver ON events(finding_id, finding_ver);
"""


class ChainTamperError(RuntimeError):
    """Raised when the SHA-256 event hash chain fails verification."""


class ConcurrencyConflictError(RuntimeError):
    """Raised when an optimistic finding_ver conflict occurs."""


def canonical_json(data: Any) -> str:
    """Deterministic UTF-8 JSON serialization matching §10.1."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(
    *,
    prev_hash: str,
    seq: int,
    event_id: str,
    mission_id: str,
    finding_id: str | None,
    finding_ver: int | None,
    actor: str,
    event_type: str,
    payload_json: str,
    ts_utc: str,
) -> str:
    """Compute SHA-256(prev_hash || canonical_json(fields)) per §10.1."""
    envelope = canonical_json(
        {
            "seq": seq,
            "event_id": event_id,
            "mission_id": mission_id,
            "finding_id": finding_id,
            "finding_ver": finding_ver,
            "actor": actor,
            "event_type": event_type,
            "payload_json": payload_json,
            "ts_utc": ts_utc,
        }
    )
    return hashlib.sha256(f"{prev_hash}{envelope}".encode("utf-8")).hexdigest()


class UnauthorizedEventWriterError(PermissionError):
    """Raised when an actor attempts to append a privileged event type it is not authorized to write."""


_HUMAN_ACTOR_PREFIXES: tuple[str, ...] = ("human:", "cli:", "slack:", "github:", "webhook:")

CANONICAL_ORACLE_ACTORS: frozenset[str] = frozenset(
    {
        "oracle.verification",
        "oracle.replay",
        "oracle.detection",
        "oracle.quality",
        "oracle.iac",
    }
)

RESERVED_AGENT_IDENTITIES: frozenset[str] = frozenset(
    {
        "security_engineer",
        "security_systems_engineer",
        "red_team",
        "pen_tester",
        "blue_team",
        "swe_agent",
        "test_engineer",
        "quality_engineer",
        "reviewer_engineer",
        "manager",
        "orchestrator",
        "supply_chain_engineer",
        "forensics_analyst",
        "compliance_analyst",
        "policy_engine",
        "active_defense",
    }
)


def is_valid_human_actor(actor: str) -> bool:
    """Verify actor uses an allowed human/channel prefix and does not impersonate an agent role."""
    if not actor or not actor.startswith(_HUMAN_ACTOR_PREFIXES):
        return False
    _, _, identity = actor.partition(":")
    ident = identity.strip().lower()
    if not ident or ident in RESERVED_AGENT_IDENTITIES:
        return False
    return True


def derive_oracle_secret(hmac_key: str, mission_id: str) -> bytes:
    """Deterministically derive a per-mission 32-byte oracle MAC secret from the mission HMAC key."""
    import hmac

    return hmac.new(
        hmac_key.encode("utf-8"),
        f"jamie-oracle-mac-v1:{mission_id}".encode("utf-8"),
        hashlib.sha256,
    ).digest()


def compute_key_commitment(hmac_key: str, mission_id: str) -> str:
    """Non-secret domain-separated commitment binding a mission to its authorized HMAC key."""
    import hmac

    return hmac.new(
        hmac_key.encode("utf-8"),
        f"jamie-key-commitment-v1:{mission_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def compute_oracle_mac(
    oracle_secret: bytes,
    *,
    mission_id: str,
    finding_id: str | None,
    actor: str,
    event_type: EventType,
    payload: dict[str, Any],
) -> str:
    """Compute HMAC-SHA256 authenticating an in-process oracle event."""
    import hmac

    envelope = canonical_json(
        {
            "mission_id": mission_id,
            "finding_id": finding_id,
            "actor": actor,
            "event_type": event_type.value,
            "payload": payload,
        }
    ).encode("utf-8")
    return hmac.new(oracle_secret, envelope, hashlib.sha256).hexdigest()


def _validate_oracle_writer(
    event_type: EventType,
    actor: str,
    *,
    oracle_secret: bytes | None,
    writer_mac: str | None,
    mission_id: str,
    finding_id: str | None,
    payload: dict[str, Any] | None,
    require_oracle_mac: bool,
) -> None:
    import hmac

    if actor not in CANONICAL_ORACLE_ACTORS:
        raise UnauthorizedEventWriterError(
            f"Event {event_type.value} requires a canonical oracle writer {sorted(CANONICAL_ORACLE_ACTORS)} (got {actor!r})"
        )
    if require_oracle_mac and oracle_secret is None:
        raise UnauthorizedEventWriterError(
            f"Mission {mission_id!r} requires oracle HMAC authentication, "
            "but Blackboard was opened without oracle_secret"
        )
    if oracle_secret is not None:
        expected = compute_oracle_mac(
            oracle_secret,
            mission_id=mission_id,
            finding_id=finding_id,
            actor=actor,
            event_type=event_type,
            payload=payload or {},
        )
        if not writer_mac or not hmac.compare_digest(writer_mac, expected):
            raise UnauthorizedEventWriterError(
                f"Event {event_type.value} from {actor!r} failed oracle HMAC writer authentication"
            )


def _validate_event_writer(
    event_type: EventType,
    actor: str,
    *,
    oracle_secret: bytes | None = None,
    writer_mac: str | None = None,
    mission_id: str = "",
    finding_id: str | None = None,
    payload: dict[str, Any] | None = None,
    require_oracle_mac: bool = False,
) -> None:
    """Enforce per-EventType writer authority and HMAC oracle authentication."""
    if not actor or not actor.strip():
        raise UnauthorizedEventWriterError("Event actor must be non-empty")
    if event_type in (EventType.ORACLE_PASSED, EventType.ORACLE_FAILED):
        _validate_oracle_writer(
            event_type,
            actor,
            oracle_secret=oracle_secret,
            writer_mac=writer_mac,
            mission_id=mission_id,
            finding_id=finding_id,
            payload=payload,
            require_oracle_mac=require_oracle_mac,
        )
    elif event_type == EventType.CHECKPOINT_RESOLVED:
        if actor != "orchestrator.timeout" and not is_valid_human_actor(actor):
            raise UnauthorizedEventWriterError(
                f"Event CHECKPOINT_RESOLVED requires a valid human/channel actor or orchestrator.timeout (got {actor!r})"
            )
    elif event_type in (EventType.FINDING_STATE_CHANGED, EventType.MISSION_STATE_CHANGED):
        if actor != "orchestrator":
            raise UnauthorizedEventWriterError(
                f"Event {event_type.value} may only be written by 'orchestrator' (got {actor!r})"
            )
    elif event_type in (EventType.ACTIVE_DEFENSE_APPLIED, EventType.ACTIVE_DEFENSE_ROLLED_BACK):
        if not actor.startswith("active_defense"):
            raise UnauthorizedEventWriterError(
                f"Event {event_type.value} requires an 'active_defense*' writer (got {actor!r})"
            )
    elif event_type == EventType.POLICY_VIOLATION_BLOCKED:
        if actor != "policy_engine":
            raise UnauthorizedEventWriterError(
                f"Event POLICY_VIOLATION_BLOCKED may only be written by 'policy_engine' (got {actor!r})"
            )


class Blackboard:
    """Append-only event-sourced Blackboard backed by SQLite WAL."""

    def __init__(self, db_path: Path, *, oracle_secret: bytes | None = None) -> None:
        self._db_path = db_path
        self._oracle_secret = oracle_secret
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA_SQL)
        cols = {row["name"] for row in self._conn.execute("PRAGMA table_info(events)").fetchall()}
        if "writer_mac" not in cols:
            self._conn.execute("ALTER TABLE events ADD COLUMN writer_mac TEXT")
        if os.name == "posix" and db_path.exists():
            os.chmod(db_path, 0o600)

    def _mission_requires_oracle_mac(self, mission_id: str) -> bool:
        row = self._conn.execute(
            "SELECT payload_json FROM events WHERE mission_id = ? AND event_type = ? ORDER BY seq ASC LIMIT 1",
            (mission_id, EventType.MISSION_CREATED.value),
        ).fetchone()
        if row is None:
            return False
        payload = json.loads(row["payload_json"])
        return bool(payload.get("oracle_mac_required", False))

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Blackboard:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def append_event(
        self,
        *,
        mission_id: str,
        actor: str,
        event_type: EventType,
        payload: dict[str, Any],
        finding_id: str | None = None,
        expected_finding_ver: int | None = None,
        ts_utc: str | None = None,
        writer_mac: str | None = None,
    ) -> EventRecord:
        """Atomically append a hash-chained event with writer authorization and optimistic finding versioning."""
        require_mac = self._mission_requires_oracle_mac(mission_id) if event_type in (
            EventType.ORACLE_PASSED,
            EventType.ORACLE_FAILED,
        ) else False
        _validate_event_writer(
            event_type,
            actor,
            oracle_secret=self._oracle_secret,
            writer_mac=writer_mac,
            mission_id=mission_id,
            finding_id=finding_id,
            payload=payload,
            require_oracle_mac=require_mac,
        )
        event_id = uuid.uuid4().hex
        ts = ts_utc or utc_now_iso()
        payload_json = canonical_json(payload)

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT seq, entry_hash FROM events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["entry_hash"] if row is not None else GENESIS_HASH
            next_seq = (row["seq"] + 1) if row is not None else 1

            finding_ver: int | None = None
            if finding_id is not None:
                ver_row = self._conn.execute(
                    "SELECT COALESCE(MAX(finding_ver), 0) AS max_ver FROM events WHERE finding_id = ?",
                    (finding_id,),
                ).fetchone()
                current_ver = int(ver_row["max_ver"])
                if expected_finding_ver is not None and current_ver != expected_finding_ver:
                    raise ConcurrencyConflictError(
                        f"Finding {finding_id} version mismatch: expected {expected_finding_ver}, actual {current_ver}"
                    )
                finding_ver = current_ver + 1
            elif expected_finding_ver is not None:
                raise ValueError("expected_finding_ver requires finding_id")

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

            self._conn.execute(
                """
                INSERT INTO events (
                    seq, event_id, mission_id, finding_id, finding_ver,
                    actor, event_type, payload_json, ts_utc, prev_hash, entry_hash, writer_mac
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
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
                    writer_mac,
                ),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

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

    def list_events(
        self,
        *,
        mission_id: str | None = None,
        finding_id: str | None = None,
    ) -> list[EventRecord]:
        if mission_id is not None and finding_id is not None:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE mission_id = ? AND finding_id = ? ORDER BY seq ASC",
                (mission_id, finding_id),
            ).fetchall()
        elif mission_id is not None:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE mission_id = ? ORDER BY seq ASC",
                (mission_id,),
            ).fetchall()
        elif finding_id is not None:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE finding_id = ? ORDER BY seq ASC",
                (finding_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM events ORDER BY seq ASC",
            ).fetchall()
        return [
            EventRecord(
                seq=int(r["seq"]),
                event_id=r["event_id"],
                mission_id=r["mission_id"],
                finding_id=r["finding_id"],
                finding_ver=r["finding_ver"],
                actor=r["actor"],
                event_type=EventType(r["event_type"]),
                payload=json.loads(r["payload_json"]),
                ts_utc=r["ts_utc"],
                prev_hash=r["prev_hash"],
                entry_hash=r["entry_hash"],
            )
            for r in rows
        ]

    def _verify_row_hash(self, row: sqlite3.Row, expected_prev: str) -> None:
        if row["prev_hash"] != expected_prev:
            raise ChainTamperError(f"Hash chain broken at seq={row['seq']}: prev_hash mismatch")
        recomputed = compute_entry_hash(
            prev_hash=row["prev_hash"],
            seq=int(row["seq"]),
            event_id=row["event_id"],
            mission_id=row["mission_id"],
            finding_id=row["finding_id"],
            finding_ver=row["finding_ver"],
            actor=row["actor"],
            event_type=row["event_type"],
            payload_json=row["payload_json"],
            ts_utc=row["ts_utc"],
        )
        if recomputed != row["entry_hash"]:
            raise ChainTamperError(f"Hash chain tampered at seq={row['seq']}: entry_hash mismatch")

    def _verify_checkpoint_row(self, row: sqlite3.Row, hmac_key: str) -> None:
        import hmac

        cp_payload = json.loads(row["payload_json"])
        sig_hex = cp_payload.get("approval_signature")
        channel = cp_payload.get("approval_channel")
        if not (sig_hex and channel):
            return
        _, _, ident = str(cp_payload.get("actor", "")).partition(":")
        token_data = {
            "channel": channel,
            "checkpoint_id": cp_payload.get("checkpoint_id"),
            "action": cp_payload.get("action"),
            "actor": ident,
            "nonce": cp_payload.get("nonce"),
            "note": cp_payload.get("note"),
        }
        expected_sig = hmac.new(
            hmac_key.encode("utf-8"),
            canonical_json(token_data).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(str(sig_hex), expected_sig):
            raise ChainTamperError(f"Checkpoint approval at seq={row['seq']} failed HMAC signature verification")

    def _verify_oracle_row(
        self,
        row: sqlite3.Row,
        *,
        needs_mac: bool,
        hmac_key: str | None,
        oracle_secret: bytes | None,
    ) -> None:
        import hmac

        stored_mac = row["writer_mac"]
        if needs_mac and not stored_mac:
            raise ChainTamperError(f"Oracle event at seq={row['seq']} is missing required writer_mac")
        sec = oracle_secret or (derive_oracle_secret(hmac_key, row["mission_id"]) if hmac_key else None)
        if sec is None or not (needs_mac or stored_mac):
            return
        expected_mac = compute_oracle_mac(
            sec,
            mission_id=row["mission_id"],
            finding_id=row["finding_id"],
            actor=row["actor"],
            event_type=EventType(row["event_type"]),
            payload=json.loads(row["payload_json"]),
        )
        if not stored_mac or not hmac.compare_digest(stored_mac, expected_mac):
            raise ChainTamperError(f"Oracle event at seq={row['seq']} failed HMAC writer_mac verification")

    def verify_chain(
        self,
        *,
        hmac_key: str | None = None,
        oracle_secret: bytes | None = None,
    ) -> int:
        """Verify the complete SHA-256 event hash chain and (when required/keyed) oracle event MACs."""
        import hmac

        rows = self._conn.execute("SELECT * FROM events ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_HASH
        missions_requiring_mac: set[str] = set()
        for row in rows:
            self._verify_row_hash(row, expected_prev)
            ev_type = row["event_type"]
            if ev_type == EventType.MISSION_CREATED.value:
                mc_payload = json.loads(row["payload_json"])
                if mc_payload.get("oracle_mac_required"):
                    missions_requiring_mac.add(row["mission_id"])
                commitment = mc_payload.get("hmac_key_commitment")
                if commitment and hmac_key:
                    expected_comm = compute_key_commitment(hmac_key, row["mission_id"])
                    if not hmac.compare_digest(str(commitment), expected_comm):
                        raise ChainTamperError(
                            f"Mission {row['mission_id']!r} HMAC key does not match recorded key commitment"
                        )
            elif ev_type == EventType.CHECKPOINT_RESOLVED.value and hmac_key:
                self._verify_checkpoint_row(row, hmac_key)
            elif ev_type in (EventType.ORACLE_PASSED.value, EventType.ORACLE_FAILED.value):
                self._verify_oracle_row(
                    row,
                    needs_mac=(row["mission_id"] in missions_requiring_mac),
                    hmac_key=hmac_key,
                    oracle_secret=oracle_secret,
                )
            expected_prev = row["entry_hash"]
        return len(rows)

    def acquire_lease(
        self,
        *,
        task_key: str,
        holder_agent: str,
        ttl_s: int = 120,
        now_utc: datetime | None = None,
    ) -> str | None:
        """Attempt to claim a task lease; reclaims expired leases automatically."""
        now = now_utc or datetime.now(UTC)
        now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_iso = (now + timedelta(seconds=ttl_s)).strftime("%Y-%m-%dT%H:%M:%SZ")
        token = secrets.token_hex(16)

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                "DELETE FROM leases WHERE task_key = ? AND expires_at_utc <= ?",
                (task_key, now_iso),
            )
            existing = self._conn.execute(
                "SELECT lease_token FROM leases WHERE task_key = ?",
                (task_key,),
            ).fetchone()
            if existing is not None:
                self._conn.execute("COMMIT")
                return None
            self._conn.execute(
                "INSERT INTO leases (task_key, holder_agent, lease_token, expires_at_utc) VALUES (?, ?, ?, ?)",
                (task_key, holder_agent, token, expires_iso),
            )
            self._conn.execute("COMMIT")
            return token
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def renew_lease(
        self,
        *,
        task_key: str,
        lease_token: str,
        ttl_s: int = 120,
        now_utc: datetime | None = None,
    ) -> bool:
        now = now_utc or datetime.now(UTC)
        expires_iso = (now + timedelta(seconds=ttl_s)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            cur = self._conn.execute(
                "UPDATE leases SET expires_at_utc = ? WHERE task_key = ? AND lease_token = ?",
                (expires_iso, task_key, lease_token),
            )
            self._conn.execute("COMMIT")
            return cur.rowcount == 1
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def release_lease(self, *, task_key: str, lease_token: str) -> bool:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            cur = self._conn.execute(
                "DELETE FROM leases WHERE task_key = ? AND lease_token = ?",
                (task_key, lease_token),
            )
            self._conn.execute("COMMIT")
            return cur.rowcount == 1
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def reclaim_expired_leases(self, now_utc: datetime | None = None) -> int:
        now = now_utc or datetime.now(UTC)
        now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            cur = self._conn.execute(
                "DELETE FROM leases WHERE expires_at_utc <= ?",
                (now_iso,),
            )
            self._conn.execute("COMMIT")
            return cur.rowcount
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def record_negative_fact(
        self,
        *,
        mission_id: str,
        actor: str,
        fact: NegativeFact,
        finding_id: str | None = None,
    ) -> EventRecord:
        return self.append_event(
            mission_id=mission_id,
            actor=actor,
            event_type=EventType.NEGATIVE_FACT_RECORDED,
            payload=fact.model_dump(),
            finding_id=finding_id,
        )

    def has_negative_fact(
        self,
        *,
        mission_id: str,
        asset_id: str,
        endpoint: str,
        cwe: str,
        payload_hash: str,
    ) -> bool:
        events = self.list_events(mission_id=mission_id)
        for ev in events:
            if ev.event_type != EventType.NEGATIVE_FACT_RECORDED:
                continue
            p = ev.payload
            if (
                p.get("asset_id") == asset_id
                and p.get("endpoint") == endpoint
                and p.get("cwe") == cwe
                and p.get("payload_hash") == payload_hash
            ):
                return True
        return False
