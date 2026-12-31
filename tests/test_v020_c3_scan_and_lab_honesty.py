"""Commit 3 (v0.2.0) tests: `jamie scan`, `jamie run --lab`, 4-vuln allowlist lab, and lab-proof honesty."""

from __future__ import annotations

import json
from pathlib import Path

from jamie.cli.main import main as cli_main

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_jamie_scan_json_sarif_and_fail_on_gate(tmp_path: Path, capsys) -> None:
    vuln_dir = tmp_path / "vuln"
    vuln_dir.mkdir()
    (vuln_dir / "app.py").write_text(
        "def run_query(cur, uid):\n"
        "    return cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n",
        encoding="utf-8",
    )

    # High finding -> fail-on=high returns exit code 2
    rc_fail = cli_main(["scan", str(vuln_dir), "--format", "json", "--fail-on", "high"])
    assert rc_fail == 2
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["gate_passed"] is False
    assert out_json["by_severity"]["high"] >= 1

    # Same repo with --fail-on none + SARIF output to file -> exit code 0 & valid SARIF 2.1.0
    sarif_path = tmp_path / "out.sarif"
    rc_ok = cli_main(
        ["scan", str(vuln_dir), "--format", "sarif", "--fail-on", "none", "--output", str(sarif_path)]
    )
    assert rc_ok == 0
    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) >= 1

    # Clean directory -> exit code 0 under --fail-on high
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "ok.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    rc_clean = cli_main(["scan", str(clean_dir), "--format", "text", "--fail-on", "high"])
    assert rc_clean == 0
    out_text = capsys.readouterr().out
    assert "Gate (fail-on=high): PASS" in out_text


def test_jamie_run_lab_cli_executes_closed_loop(capsys) -> None:
    rc = cli_main(["run", "--lab", "--runs", "1"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "VERIFIED 3/3 -> PATCHED 3/3 -> REPLAY_BLOCKED 3/3 -> CLOSED 3/3" in out
    assert "FAILED pre-patch=True -> PASSED post-patch=True" in out


def test_lab_proof_honesty_no_inline_replace_and_real_artifacts() -> None:
    harness = (REPO_ROOT / "benchmarks" / "run_lab_closed_loop.py").read_text(encoding="utf-8")
    assert ".replace(" not in harness, "Lab proof harness must not use hardcoded str.replace() patching"
    assert "remediate_lab.diff" in harness
    assert "test_lab_security.py" in harness
    assert "git" in harness and "apply" in harness

    patch_file = REPO_ROOT / "lab" / "patches" / "remediate_lab.diff"
    test_file = REPO_ROOT / "lab" / "tests" / "test_lab_security.py"
    app_file = REPO_ROOT / "lab" / "app" / "app.py"
    assert patch_file.is_file() and "ALLOWED_CALLBACK_PATHS" in patch_file.read_text(encoding="utf-8")
    assert test_file.is_file() and "test_webhook_callback_enforces_allowlist_matrix" in test_file.read_text(encoding="utf-8")
    assert "test_post_records_requires_authentication" in test_file.read_text(encoding="utf-8")
    assert "def do_POST" in app_file.read_text(encoding="utf-8")
