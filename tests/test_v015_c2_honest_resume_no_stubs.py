"""Regression tests for v0.1.5 Commit 2: jamie resume NEVER fabricates verification, patches, replay, or Tier 3 defense."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from jamie.cli.main import main as cli_main
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType
from jamie.policy.roe import sign_roe_hmac


def _init_git_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=str(repo_dir), check=True, capture_output=True)


def _write_signed_roe(tmp_path: Path, target: Path, secret: str, mission_id: str) -> Path:
    base_roe = Path(__file__).resolve().parents[1] / "configs" / "roe.lab.yaml"
    roe_dict = yaml.safe_load(base_roe.read_text(encoding="utf-8"))
    roe_dict["mission_id"] = mission_id
    roe_dict["scope"]["repos"] = [str(target)]
    from datetime import UTC, datetime, timedelta

    _now = datetime.now(UTC)
    roe_dict["authorization"]["window_utc"] = {
        "start": (_now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end": (_now + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    roe_dict["authorization"]["signature"]["scheme"] = "hmac-sha256"
    roe_dict["authorization"]["signature"]["value"] = sign_roe_hmac(roe_dict, secret)
    roe_path = tmp_path / f"roe_{mission_id}.yaml"
    roe_path.write_text(yaml.safe_dump(roe_dict, sort_keys=False), encoding="utf-8")
    return roe_path


def test_resume_without_verifier_or_patch_never_fabricates_oracle_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "v015-honest-secret"
    target = tmp_path / "app"
    target.mkdir()
    (target / "svc.py").write_text(
        "def run_q(cur, uid):\n    cur.execute(f'SELECT * FROM t WHERE id={uid}')\n",
        encoding="utf-8",
    )
    roe_path = _write_signed_roe(tmp_path, target, secret, "m-v015-nostub")
    db_path = tmp_path / "bb.sqlite"
    monkeypatch.setenv("JAMIE_HONEST_KEY", secret)

    assert cli_main(
        ["run", "--roe", str(roe_path), "--db", str(db_path), "--target", str(target), "--hmac-key-env", "JAMIE_HONEST_KEY"]
    ) == 0
    run_out = json.loads(capsys.readouterr().out)
    cp4_id = run_out["pending_checkpoints"][0]

    assert cli_main(
        [
            "checkpoints",
            "resolve",
            "--db",
            str(db_path),
            "--mission",
            "m-v015-nostub",
            "--id",
            cp4_id,
            "--action",
            "APPROVE",
            "--actor",
            "human:alice",
            "--hmac-key-env",
            "JAMIE_HONEST_KEY",
        ]
    ) == 0
    _ = capsys.readouterr()

    # Run resume with NO --verify-cmd and NO git patch -> MUST fail closed with 0 verified/patched/closed
    assert cli_main(
        ["resume", "--roe", str(roe_path), "--db", str(db_path), "--target", str(target), "--hmac-key-env", "JAMIE_HONEST_KEY"]
    ) == 0
    res_out = json.loads(capsys.readouterr().out)
    assert res_out["findings_verified"] == 0
    assert res_out["findings_patched"] == 0
    assert res_out["findings_replay_blocked"] == 0
    assert res_out["findings_closed"] == 0
    assert res_out["findings_awaiting_evidence"] == 1
    assert res_out["status"] == "PAUSED_ON_CHECKPOINT"

    # Zero oracle.verification or oracle.replay ORACLE_PASSED events may exist on the Blackboard
    bb = Blackboard(db_path)
    try:
        forged_oracles = [
            ev
            for ev in bb.list_events(mission_id="m-v015-nostub")
            if ev.event_type == EventType.ORACLE_PASSED and ev.actor in ("oracle.verification", "oracle.replay")
        ]
        assert forged_oracles == []
    finally:
        bb.close()


def test_resume_rejects_dummy_comment_edit_that_does_not_fix_vulnerability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "v015-dummy-diff-secret"
    target = tmp_path / "app"
    target.mkdir()
    svc = target / "svc.py"
    svc.write_text(
        "def run_q(cur, uid):\n    cur.execute(f'SELECT * FROM t WHERE id={uid}')\n",
        encoding="utf-8",
    )
    _init_git_repo(target)
    roe_path = _write_signed_roe(tmp_path, target, secret, "m-v015-dummy")
    db_path = tmp_path / "bb.sqlite"
    monkeypatch.setenv("JAMIE_DUMMY_KEY", secret)

    assert cli_main(
        ["run", "--roe", str(roe_path), "--db", str(db_path), "--target", str(target), "--hmac-key-env", "JAMIE_DUMMY_KEY"]
    ) == 0
    cp4_id = json.loads(capsys.readouterr().out)["pending_checkpoints"][0]

    assert cli_main(
        [
            "checkpoints",
            "resolve",
            "--db",
            str(db_path),
            "--mission",
            "m-v015-dummy",
            "--id",
            cp4_id,
            "--action",
            "APPROVE",
            "--actor",
            "human:alice",
            "--hmac-key-env",
            "JAMIE_DUMMY_KEY",
        ]
    ) == 0
    _ = capsys.readouterr()

    # Make a dummy comment edit (real git diff, but SQLi is STILL vulnerable!)
    svc.write_text(
        "# cosmetic comment\ndef run_q(cur, uid):\n    cur.execute(f'SELECT * FROM t WHERE id={uid}')\n",
        encoding="utf-8",
    )

    assert cli_main(
        [
            "resume",
            "--roe",
            str(roe_path),
            "--db",
            str(db_path),
            "--target",
            str(target),
            "--hmac-key-env",
            "JAMIE_DUMMY_KEY",
            "--verify-cmd",
            f"{sys.executable} -c 'import os; print(\"JAMIE_VERIFIED:\" + os.environ[\"JAMIE_FINDING_ID\"] + \":\" + os.environ[\"JAMIE_VERIFY_NONCE\"])'",
        ]
    ) == 0
    res_out = json.loads(capsys.readouterr().out)
    assert res_out["findings_verified"] == 1
    # Comment-only diff is rejected before PATCH_CANDIDATE by the substantive diff guard
    assert res_out["findings_patched"] == 0
    assert res_out["findings_replay_blocked"] == 0
    assert res_out["findings_closed"] == 0
    assert res_out["findings_awaiting_evidence"] == 1
