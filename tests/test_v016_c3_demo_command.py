"""Regression tests for v0.1.6 Commit 3: zero-config `jamie demo` command."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from jamie.cli.main import main as cli_main


def test_jamie_demo_runs_zero_config_and_writes_valid_reports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_dir = tmp_path / "demo_out"
    rc = cli_main(["demo", "--output-dir", str(out_dir), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)

    assert payload["mission_id"] == "jamie-demo"
    assert payload["audit_chain_valid"] is True
    assert payload["candidates_found"] >= 1
    assert payload["detection_rules_passed"] >= 1
    assert payload["audit_chain_events"] >= 5

    report_md = Path(payload["report_md"])
    report_sarif = Path(payload["report_sarif"])
    assert report_md.is_file()
    assert report_sarif.is_file()

    md_text = report_md.read_text(encoding="utf-8")
    assert "# Jamie Mission Report: `jamie-demo`" in md_text

    sarif = json.loads(report_sarif.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "Jamie"
    assert len(sarif["runs"][0]["results"]) >= 1


def test_jamie_demo_human_readable_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_dir = tmp_path / "demo_human"
    rc = cli_main(["demo", "--output-dir", str(out_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Jamie Demo Complete (jamie-demo)" in out
    assert "Audit Chain & MACs:  VALID" in out
    assert "report.sarif" in out
