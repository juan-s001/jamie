"""Regression tests for v0.1.4 Commit 1: durable per-mission oracle MAC derivation and fail-closed audit verify."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
import yaml

from jamie.cli.main import main as cli_main
from jamie.core.blackboard import (
    Blackboard,
    ChainTamperError,
    UnauthorizedEventWriterError,
    derive_oracle_secret,
)
from jamie.core.schemas import EventType
from jamie.policy.roe import sign_roe_hmac
from jamie.runtime.runner import run_mission


def _write_signed_roe(tmp_path: Path, target: Path, secret: str) -> Path:
    base_roe = Path(__file__).resolve().parents[1] / "configs" / "roe.lab.yaml"
    roe_dict = yaml.safe_load(base_roe.read_text(encoding="utf-8"))
    roe_dict["mission_id"] = "m-v014-c1"
    roe_dict["scope"]["repos"] = [str(target)]
    from datetime import UTC, datetime, timedelta

    _now = datetime.now(UTC)
    roe_dict["authorization"]["window_utc"] = {
        "start": (_now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end": (_now + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    roe_dict["authorization"]["signature"]["scheme"] = "hmac-sha256"
    roe_dict["authorization"]["signature"]["value"] = sign_roe_hmac(roe_dict, secret)
    roe_path = tmp_path / "roe_signed.yaml"
    roe_path.write_text(yaml.safe_dump(roe_dict, sort_keys=False), encoding="utf-8")
    return roe_path


def test_reopened_blackboard_without_secret_rejects_forged_oracle_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "v014-durable-oracle-secret"
    target = tmp_path / "app"
    target.mkdir()
    (target / "svc.py").write_text(
        "def run_q(cur, uid):\n    cur.execute(f'SELECT * FROM t WHERE id={uid}')\n",
        encoding="utf-8",
    )
    roe_path = _write_signed_roe(tmp_path, target, secret)
    db_path = tmp_path / "bb.sqlite"

    summary = run_mission(
        roe_path=roe_path,
        db_path=db_path,
        target_repo=target,
        dry_run=False,
        hmac_key=secret,
    )
    assert summary.candidates_found >= 1

    # Re-opening Blackboard(db) with NO secret must fail closed on any oracle.* write
    reopened = Blackboard(db_path)
    try:
        with pytest.raises(UnauthorizedEventWriterError, match="requires oracle HMAC authentication"):
            reopened.append_event(
                mission_id="m-v014-c1",
                actor="oracle.verification",
                event_type=EventType.ORACLE_PASSED,
                finding_id="F-forged",
                payload={"verified": True},
            )
    finally:
        reopened.close()

    # Audit verify with the right key passes both chain and oracle MAC checks
    monkeypatch.setenv("JAMIE_TEST_KEY", secret)
    rc = cli_main(["audit", "verify", "--db", str(db_path), "--hmac-key-env", "JAMIE_TEST_KEY"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is True
    assert out["oracle_mac_verified"] is True

    # Audit verify with the WRONG key fails MAC verification
    monkeypatch.setenv("JAMIE_TEST_KEY", "wrong-key")
    rc_bad = cli_main(["audit", "verify", "--db", str(db_path), "--hmac-key-env", "JAMIE_TEST_KEY"])
    assert rc_bad == 2
    out_bad = json.loads(capsys.readouterr().out)
    assert out_bad["valid"] is False
    assert "key commitment" in out_bad["error"] or "writer_mac" in out_bad["error"]

    # Tampering with stored writer_mac directly in SQLite is caught even if hash chain is intact
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE events SET writer_mac = 'deadbeef' WHERE event_type = 'ORACLE_PASSED'")
    conn.commit()
    conn.close()

    bb_check = Blackboard(db_path)
    try:
        with pytest.raises(ChainTamperError, match="writer_mac"):
            bb_check.verify_chain(oracle_secret=derive_oracle_secret(secret, "m-v014-c1"))
    finally:
        bb_check.close()
