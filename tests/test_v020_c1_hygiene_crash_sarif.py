"""Regression tests for v0.2.0 Commit 1: dynamic RoE windows, version-sync, crash-resume, and SARIF 2.1.0 validation."""

from __future__ import annotations

import json
import re
import sqlite3
import subprocess
import sys
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from jamie.cli.main import main as cli_main
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType
from jamie.policy.roe import RoEValidationError, load_roe, sign_roe_hmac, validate_roe_window

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_validate_roe_window_expired_warning_and_healthy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base_roe = yaml.safe_load((REPO_ROOT / "configs" / "roe.lab.yaml").read_text(encoding="utf-8"))
    now = datetime.now(UTC)

    # 1. Expired -> fail closed
    expired = dict(base_roe)
    expired["authorization"] = dict(base_roe["authorization"])
    expired["authorization"]["window_utc"] = {
        "start": (now - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end": (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    p_exp = tmp_path / "roe_exp.yaml"
    p_exp.write_text(yaml.safe_dump(expired, sort_keys=False), encoding="utf-8")
    with pytest.raises(RoEValidationError):
        validate_roe_window(load_roe(p_exp), warn_days=90, now_utc=now)

    # 2. Expiring in 10 days -> warning returned and printed by jamie doctor --roe
    soon = dict(base_roe)
    soon["authorization"] = dict(base_roe["authorization"])
    soon["authorization"]["window_utc"] = {
        "start": (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end": (now + timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    p_soon = tmp_path / "roe_soon.yaml"
    p_soon.write_text(yaml.safe_dump(soon, sort_keys=False), encoding="utf-8")
    warn = validate_roe_window(load_roe(p_soon), warn_days=90, now_utc=now)
    assert warn is not None and "WARNING" in warn

    rc_doc = cli_main(["doctor", "--roe", str(p_soon)])
    assert rc_doc == 0
    captured = capsys.readouterr()
    assert "WARNING" in captured.err
    assert json.loads(captured.out)["roe_window_ok"] is True

    # 3. jamie roe sign --window-days 90 creates a fresh active window with no warning
    monkeypatch.setenv("JAMIE_WIN_KEY", "test-win-secret")
    out_roe = tmp_path / "roe_90d.yaml"
    rc_sign = cli_main(
        [
            "roe",
            "sign",
            "--roe",
            str(p_exp),
            "--out",
            str(out_roe),
            "--hmac-key-env",
            "JAMIE_WIN_KEY",
            "--window-days",
            "90",
        ]
    )
    assert rc_sign == 0
    _ = capsys.readouterr()
    assert validate_roe_window(load_roe(out_roe), warn_days=85, now_utc=now) is None


def test_version_sync_across_pyproject_exporter_changelog_and_readme() -> None:
    pyproj = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = str(pyproj["project"]["version"])

    exporter_src = (REPO_ROOT / "src" / "jamie" / "reporting" / "exporter.py").read_text(encoding="utf-8")
    assert f'"version": "{version}"' in exporter_src

    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    m = re.search(r"^## \[(\d+\.\d+\.\d+)\]", changelog, re.MULTILINE)
    assert m is not None and m.group(1) == version

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert f"Current scope (`v{version}`" in readme


def test_crash_recovery_resume_no_duplicate_oracles_and_tamper_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "v020-crash-secret"
    target = tmp_path / "app"
    target.mkdir()
    svc = target / "svc.py"
    svc.write_text("def q(cur, uid):\n    cur.execute(f'SELECT * FROM t WHERE id={uid}')\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=str(target), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=str(target), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=str(target), check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=str(target), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(target), check=True, capture_output=True)

    base_roe = yaml.safe_load((REPO_ROOT / "configs" / "roe.lab.yaml").read_text(encoding="utf-8"))
    base_roe["mission_id"] = "m-v020-crash"
    base_roe["scope"]["repos"] = [str(target)]
    base_roe["authorization"]["signature"]["scheme"] = "hmac-sha256"
    base_roe["authorization"]["signature"]["value"] = sign_roe_hmac(base_roe, secret)
    roe_path = tmp_path / "roe.yaml"
    roe_path.write_text(yaml.safe_dump(base_roe, sort_keys=False), encoding="utf-8")
    db_path = tmp_path / "bb.sqlite"
    monkeypatch.setenv("JAMIE_CRASH_KEY", secret)

    # 1. Start mission -> pauses at CP-4 (simulating process exit / crash)
    assert cli_main(
        ["run", "--roe", str(roe_path), "--db", str(db_path), "--target", str(target), "--hmac-key-env", "JAMIE_CRASH_KEY"]
    ) == 0
    cp4_id = json.loads(capsys.readouterr().out)["pending_checkpoints"][0]

    # 2. Signed CP-4 approval + real fix
    assert cli_main(
        [
            "checkpoints", "resolve", "--db", str(db_path), "--mission", "m-v020-crash",
            "--id", cp4_id, "--action", "APPROVE", "--actor", "human:alice", "--hmac-key-env", "JAMIE_CRASH_KEY",
        ]
    ) == 0
    _ = capsys.readouterr()
    svc.write_text("def q(cur, uid):\n    cur.execute('SELECT * FROM t WHERE id = ?', (uid,))\n", encoding="utf-8")

    # 3. Resume -> reaches CLOSED with exact single verification + replay oracle events
    assert cli_main(
        [
            "resume", "--roe", str(roe_path), "--db", str(db_path), "--target", str(target),
            "--hmac-key-env", "JAMIE_CRASH_KEY", "--verify-cmd", f"{sys.executable} -c 'import os; print(\"JAMIE_VERIFIED:\" + os.environ[\"JAMIE_FINDING_ID\"] + \":\" + os.environ[\"JAMIE_VERIFY_NONCE\"])'",
        ]
    ) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["findings_closed"] == 1

    bb = Blackboard(db_path)
    try:
        ver_events = [e for e in bb.list_events(mission_id="m-v020-crash") if e.actor == "oracle.verification"]
        rep_events = [e for e in bb.list_events(mission_id="m-v020-crash") if e.actor == "oracle.replay"]
        assert len(ver_events) == 1
        assert len(rep_events) == 1
    finally:
        bb.close()

    # 4. Tamper one entry_hash in SQLite -> audit verify fails closed (exit 2, clean JSON)
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE events SET entry_hash = '0000' WHERE seq = 1")
    conn.commit()
    conn.close()
    assert cli_main(["audit", "verify", "--db", str(db_path), "--hmac-key-env", "JAMIE_CRASH_KEY"]) == 2
    aud_err = json.loads(capsys.readouterr().out)
    assert aud_err["valid"] is False


def test_sarif_210_structural_validation_on_demo_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_dir = tmp_path / "sarif_demo"
    assert cli_main(["demo", "--output-dir", str(out_dir), "--json"]) == 0
    _ = capsys.readouterr()

    sarif = json.loads((out_dir / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    assert isinstance(sarif["runs"], list) and len(sarif["runs"]) == 1
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "Jamie"
    assert isinstance(driver["version"], str) and driver["version"]
    results = sarif["runs"][0]["results"]
    assert len(results) >= 1
    for res in results:
        assert "ruleId" in res and isinstance(res["ruleId"], str)
        assert res["level"] in ("error", "warning", "note", "none")
        assert "message" in res and "text" in res["message"]
        assert isinstance(res["locations"], list) and len(res["locations"]) >= 1
        phys = res["locations"][0]["physicalLocation"]
        assert "uri" in phys["artifactLocation"]
        assert phys["region"]["startLine"] >= 1
