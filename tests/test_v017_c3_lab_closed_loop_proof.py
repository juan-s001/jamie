"""Regression test for v0.1.7 Commit 3: real closed-loop lab proof exercising all 3 predicates, fail-pre/pass-post, replay, and CP-4."""

from __future__ import annotations

import importlib.util
from pathlib import Path


def test_real_closed_loop_lab_proof_passes_all_three_predicates_and_replays() -> None:
    script_path = Path(__file__).resolve().parents[1] / "benchmarks" / "run_lab_closed_loop.py"
    spec = importlib.util.spec_from_file_location("jamie_lab_proof", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    summary = mod.run_lab_proof(runs=2)
    assert summary["all_runs_passed"] is True
    assert summary["seeded_vulns_closed_per_run"] == "3/3"
    assert summary["predicates_exercised"] == ["cross_identity_differential", "canary_row", "oob_canary"]
    for run in summary["per_run"]:
        assert run["verified"] == 3
        assert run["patched"] == 3
        assert run["replay_blocked"] == 3
        assert run["closed"] == 3
        assert run["pre_patch_test_failed"] is True
        assert run["post_patch_test_passed"] is True
        assert run["audit_events_verified"] >= 60
