"""Tests for P1.1: Core schemas, ArtifactStore, and event-sourced SQLite WAL Blackboard."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from jamie.core.artifacts import ArtifactIntegrityError, ArtifactStore
from jamie.core.blackboard import Blackboard, ChainTamperError, ConcurrencyConflictError
from jamie.core.schemas import (
    Candidate,
    EventType,
    FlakePolicy,
    NegativeFact,
    normalize_posix_path,
)


def test_normalize_posix_path_handles_windows_and_blocks_traversal() -> None:
    assert normalize_posix_path(r"src\app\routes.py") == "src/app/routes.py"
    assert normalize_posix_path("./lab/app/app.py") == "lab/app/app.py"
    with pytest.raises(ValueError):
        normalize_posix_path("../etc/passwd")
    with pytest.raises(ValueError):
        normalize_posix_path("/etc/passwd")


def test_candidate_schema_rejects_extra_fields_and_normalizes_dedup_key() -> None:
    c = Candidate(
        finding_id="F-1",
        asset_id="lab-app",
        sink_symbol="get_invoice",
        file_path=r"lab\app\routes.py",
        cwe="CWE-89",
        title="SQL Injection",
        source_tool="semgrep",
    )
    assert c.dedup_key == ("lab-app", "get_invoice", "lab/app/routes.py", "CWE-89")

    with pytest.raises(ValidationError):
        Candidate(
            finding_id="F-2",
            asset_id="lab-app",
            sink_symbol="fn",
            file_path="app.py",
            cwe="CWE-89",
            title="t",
            source_tool="semgrep",
            injected_field="evil",  # type: ignore[call-arg]
        )

    with pytest.raises(ValidationError):
        FlakePolicy(runs=2, min_pass=3)


def test_artifact_store_roundtrip_permissions_and_tamper_detection(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "mission-1")
    digest = store.put_text("evidence payload")
    assert store.exists(digest)
    assert store.get_text(digest) == "evidence payload"

    if os.name == "posix":
        dir_mode = stat.S_IMODE(store.root.stat().st_mode)
        file_mode = stat.S_IMODE((store.root / digest).stat().st_mode)
        assert dir_mode == 0o700
        assert file_mode == 0o600

    with pytest.raises(ValueError):
        store.get_bytes("../escape")

    # Tamper with artifact bytes on disk -> must fail SHA-256 verification
    (store.root / digest).write_bytes(b"corrupted")
    with pytest.raises(ArtifactIntegrityError):
        store.get_bytes(digest)


def test_blackboard_hash_chain_optimistic_locking_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "blackboard.db"
    with Blackboard(db_path) as bb:
        e1 = bb.append_event(
            mission_id="m1",
            actor="orchestrator",
            event_type=EventType.MISSION_CREATED,
            payload={"tier": 2},
        )
        assert e1.seq == 1
        assert e1.finding_id is None
        assert e1.finding_ver is None

        e2 = bb.append_event(
            mission_id="m1",
            actor="sec_eng",
            event_type=EventType.CANDIDATE_CREATED,
            payload={"cwe": "CWE-89"},
            finding_id="F-1",
            expected_finding_ver=0,
        )
        assert e2.finding_ver == 1

        # Optimistic concurrency conflict must be rejected
        with pytest.raises(ConcurrencyConflictError):
            bb.append_event(
                mission_id="m1",
                actor="sec_eng",
                event_type=EventType.HYPOTHESIS_CREATED,
                payload={},
                finding_id="F-1",
                expected_finding_ver=0,
            )

        assert bb.verify_chain() == 2

    # Direct SQL tamper must trigger ChainTamperError
    raw = sqlite3.connect(str(db_path))
    raw.execute("UPDATE events SET payload_json = '{\"cwe\":\"CWE-999\"}' WHERE seq = 2")
    raw.commit()
    raw.close()

    with Blackboard(db_path) as bb:
        with pytest.raises(ChainTamperError):
            bb.verify_chain()


def test_blackboard_leases_and_negative_facts(tmp_path: Path) -> None:
    db_path = tmp_path / "leases.db"
    t0 = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)

    with Blackboard(db_path) as bb:
        tok1 = bb.acquire_lease(task_key="F-1:exploit", holder_agent="pen_1", ttl_s=60, now_utc=t0)
        assert tok1 is not None
        # Second agent cannot claim active lease
        assert bb.acquire_lease(task_key="F-1:exploit", holder_agent="pen_2", ttl_s=60, now_utc=t0) is None
        # Renew works for holder only
        assert bb.renew_lease(task_key="F-1:exploit", lease_token=tok1, ttl_s=60, now_utc=t0 + timedelta(seconds=30))
        assert not bb.renew_lease(task_key="F-1:exploit", lease_token="wrong", ttl_s=60, now_utc=t0)
        # After expiry, another agent can reclaim
        tok2 = bb.acquire_lease(
            task_key="F-1:exploit",
            holder_agent="pen_2",
            ttl_s=60,
            now_utc=t0 + timedelta(seconds=120),
        )
        assert tok2 is not None and tok2 != tok1
        assert bb.release_lease(task_key="F-1:exploit", lease_token=tok2)

        # NegativeFact dead-end memory
        ph = hashlib.sha256(b"' OR 1=1--").hexdigest()
        assert not bb.has_negative_fact(
            mission_id="m1", asset_id="lab-app", endpoint="/login", cwe="CWE-89", payload_hash=ph
        )
        bb.record_negative_fact(
            mission_id="m1",
            actor="pen_tester",
            fact=NegativeFact(
                asset_id="lab-app",
                endpoint="/login",
                cwe="CWE-89",
                payload_hash=ph,
                reason="Parameterized query blocked injection",
            ),
            finding_id="F-1",
        )
        assert bb.has_negative_fact(
            mission_id="m1", asset_id="lab-app", endpoint="/login", cwe="CWE-89", payload_hash=ph
        )
        assert bb.verify_chain() == 1
