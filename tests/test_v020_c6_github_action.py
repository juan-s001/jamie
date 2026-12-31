"""Commit 6 (v0.2.0) tests: Dogfooded composite GitHub Action structure and self-scan gate."""

from __future__ import annotations

from pathlib import Path

import yaml

from jamie.runtime.runner import run_scan

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_composite_action_and_self_workflow_valid_and_pinned() -> None:
    action_path = REPO_ROOT / ".github" / "actions" / "jamie-scan" / "action.yml"
    wf_path = REPO_ROOT / ".github" / "workflows" / "self-action.yml"
    assert action_path.is_file()
    assert wf_path.is_file()

    action = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert action["runs"]["using"] == "composite"
    assert {"target", "fail-on", "sast-backend", "sarif-file"}.issubset(action["inputs"].keys())

    wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    assert wf["permissions"] == {"contents": "read"}
    steps = wf["jobs"]["dogfood-jamie-scan"]["steps"]
    assert any(s.get("uses") == "./.github/actions/jamie-scan" for s in steps)
    for s in steps:
        uses = s.get("uses", "")
        if uses and not uses.startswith("./"):
            # Every external GitHub Action must be pinned to a 40-char commit SHA
            ref = uses.split("@", 1)[1].split()[0]
            assert len(ref) == 40, f"Unpinned external action in self-action.yml: {uses}"


def test_jamie_self_scan_on_src_passes_high_gate() -> None:
    res = run_scan(REPO_ROOT / "src", sast_backend="builtin", fail_on="high")
    assert res["gate_passed"] is True
    assert res["exit_code"] == 0
    assert res["by_severity"]["critical"] == 0
    assert res["by_severity"]["high"] == 0
