"""Regression tests for v0.1.5 Commit 1: mission key commitment rejects wrong approval keys."""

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
    roe_dict["mission_id"] = "m-v015-c1"
    roe_dict["scope"]["repos"] = [str(target)]
    from datetime import UTC, datetime, timedelta

    _now = datetime.now(UTC)
    roe_dict["authorization"]["window_utc"] = {
        "start": (_now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end": (_now + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    roe_dict["authorization"]["signature"]["scheme"] = "hmac-sha256"
    roe_dict["authorization"]["signature"]["value"] = sign_roe_hmac(roe_dict, secret)
    roe_path = tmp_path / "roe.yaml"
    roe_path.write_text(yaml.safe_dump(roe_dict, sort_keys=False), encoding="utf-8")
    return roe_path


def test_wrong_hmac_key_rejected_on_cli_checkpoint_resolve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real_secret = "v015-real-mission-key"
    target = tmp_path / "app"
    target.mkdir()
    (target / "svc.py").write_text(
        "def run_q(cur, uid):\n    cur.execute(f'SELECT * FROM t WHERE id={uid}')\n",
        encoding="utf-8",
    )
    roe_path = _write_signed_roe(tmp_path, target, real_secret)
    db_path = tmp_path / "bb.sqlite"

    summary = run_mission(
        roe_path=roe_path,
        db_path=db_path,
        target_repo=target,
        dry_run=False,
        hmac_key=real_secret,
    )
    cp_id = summary.pending_checkpoints[0]

    # 1. Wrong key (e.g. JAMIE_ROE_KEY=wrong) MUST be rejected!
    monkeypatch.setenv("JAMIE_ROE_KEY", "wrong")
    rc_wrong = cli_main(
        [
            "checkpoints",
            "resolve",
            "--db",
            str(db_path),
            "--mission",
            "m-v015-c1",
            "--id",
            cp_id,
            "--action",
            "APPROVE",
            "--actor",
            "human:mallory",
            "--hmac-key-env",
            "JAMIE_ROE_KEY",
        ]
    )
    assert rc_wrong == 1
    err = json.loads(capsys.readouterr().err)
    assert err["type"] == "CheckpointError"
    assert "does not match the authorized key" in err["error"]

    # 2. Correct mission key succeeds and passes audit verify (including approval signature)
    monkeypatch.setenv("JAMIE_ROE_KEY", real_secret)
    rc_ok = cli_main(
        [
            "checkpoints",
            "resolve",
            "--db",
            str(db_path),
            "--mission",
            "m-v015-c1",
            "--id",
            cp_id,
            "--action",
            "APPROVE",
            "--actor",
            "human:alice",
            "--hmac-key-env",
            "JAMIE_ROE_KEY",
        ]
    )
    assert rc_ok == 0
    _ = capsys.readouterr()

    rc_aud = cli_main(["audit", "verify", "--db", str(db_path), "--hmac-key-env", "JAMIE_ROE_KEY"])
    assert rc_aud == 0
    aud = json.loads(capsys.readouterr().out)
    assert aud["valid"] is True

    # 3. Audit verify with wrong key fails commitment check
    monkeypatch.setenv("JAMIE_ROE_KEY", "wrong")
    rc_aud_bad = cli_main(["audit", "verify", "--db", str(db_path), "--hmac-key-env", "JAMIE_ROE_KEY"])
    assert rc_aud_bad == 2
