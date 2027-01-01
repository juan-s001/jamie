"""Regression tests for v0.1.4 Commit 2: default-on signed approvals on live missions and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from jamie.cli.main import main as cli_main
from jamie.policy.roe import sign_roe_hmac
from jamie.runtime.runner import run_mission


def _write_signed_roe(tmp_path: Path, target: Path, secret: str) -> Path:
    base_roe = Path(__file__).resolve().parents[1] / "configs" / "roe.lab.yaml"
    roe_dict = yaml.safe_load(base_roe.read_text(encoding="utf-8"))
    roe_dict["mission_id"] = "m-v014-c2"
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


def test_live_mission_rejects_unsigned_cli_approval_and_accepts_signed_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "v014-approval-secret"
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
    assert len(summary.pending_checkpoints) >= 1
    cp_id = summary.pending_checkpoints[0]

    # Ensure JAMIE_HMAC_KEY is not set in env
    monkeypatch.delenv("JAMIE_HMAC_KEY", raising=False)

    # 1. Unsigned CLI approval on a live Tier 2 mission MUST be rejected
    rc_unsigned = cli_main(
        [
            "checkpoints",
            "resolve",
            "--db",
            str(db_path),
            "--mission",
            "m-v014-c2",
            "--id",
            cp_id,
            "--action",
            "APPROVE",
            "--actor",
            "human:alice",
        ]
    )
    assert rc_unsigned == 1
    err = json.loads(capsys.readouterr().err)
    assert err["type"] == "CheckpointError"
    assert "HMAC-signed approvals" in err["error"]

    # 2. Bad signature with explicit --hmac-key-env MUST be rejected
    monkeypatch.setenv("JAMIE_CP_KEY", secret)
    rc_bad_sig = cli_main(
        [
            "checkpoints",
            "resolve",
            "--db",
            str(db_path),
            "--mission",
            "m-v014-c2",
            "--id",
            cp_id,
            "--action",
            "APPROVE",
            "--actor",
            "human:alice",
            "--hmac-key-env",
            "JAMIE_CP_KEY",
            "--nonce",
            "n-1",
            "--signature",
            "00" * 32,
        ]
    )
    assert rc_bad_sig == 1
    err_sig = json.loads(capsys.readouterr().err)
    assert "Invalid approval token signature" in err_sig["error"]

    # 3. Signed approval via --hmac-key-env succeeds
    rc_ok = cli_main(
        [
            "checkpoints",
            "resolve",
            "--db",
            str(db_path),
            "--mission",
            "m-v014-c2",
            "--id",
            cp_id,
            "--action",
            "APPROVE",
            "--actor",
            "human:alice",
            "--hmac-key-env",
            "JAMIE_CP_KEY",
            "--nonce",
            "n-valid-1",
        ]
    )
    assert rc_ok == 0
    rec = json.loads(capsys.readouterr().out)
    assert rec["status"] == "RESOLVED"
    assert rec["action"] == "APPROVE"
    assert rec["actor"] == "human:alice"
