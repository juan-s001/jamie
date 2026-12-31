"""Commit 7 (v0.2.0) tests: 50-case external Python CWE benchmark corpus and CI gate."""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_external_runner():
    script = REPO_ROOT / "benchmarks" / "run_external_benchmark.py"
    spec = importlib.util.spec_from_file_location("jamie_ext_bench_test", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_external_50_case_benchmark_passes_gate_and_is_deterministic() -> None:
    mod = _load_external_runner()
    r1 = mod.run_external_benchmark()
    r2 = mod.run_external_benchmark()

    assert r1["total_cases"] == 50
    assert r1["vulnerable_cases"] == 25
    assert r1["safe_cases"] == 25
    assert r1["recall"] >= 0.80
    assert r1["false_positive_rate"] <= 0.10
    assert r1["precision"] >= 0.85

    # Exact determinism across consecutive runs
    assert r1["tp"] == r2["tp"]
    assert r1["fp"] == r2["fp"]
    assert r1["tn"] == r2["tn"]
    assert r1["fn"] == r2["fn"]
    assert r1["missed_cases"] == r2["missed_cases"]
    assert r1["false_positive_cases"] == r2["false_positive_cases"]
    assert r1["corpus_sha256"] == r2["corpus_sha256"]

    # Honest reporting: hard interprocedural cases are explicitly tracked as named misses
    assert len(r1["missed_cases"]) >= 1
