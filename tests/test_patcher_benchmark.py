"""Tests verifying the reproducible patcher benchmark harness detects valid fixes and all failure classes."""

from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_harness():
    script = Path(__file__).resolve().parents[1] / "benchmarks" / "run_patcher_benchmark.py"
    spec = importlib.util.spec_from_file_location("run_patcher_benchmark", script)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_patcher_benchmark_mock_harness_outcomes() -> None:
    mod = _load_harness()
    summary = mod.run_patcher_benchmark()
    assert summary["mode"] == "mock_harness"
    assert summary["attempted"] == 6
    assert summary["replay_blocked"] == 3
    assert summary["rework_needed"] == 3

    by_id = {c["id"]: c["outcome"] for c in summary["cases"]}
    assert by_id["cwe89-sqli-fixed"] == "replay_blocked"
    assert by_id["cwe78-cmdi-fixed"] == "replay_blocked"
    assert by_id["cwe22-traversal-fixed"] == "replay_blocked"
    assert by_id["cwe22-comment-only"] == "rework_comment_only"
    assert by_id["cwe22-moved-helper"] == "rework_still_vulnerable"
    assert by_id["protected-path-violation"] == "rework_path_blocked"
