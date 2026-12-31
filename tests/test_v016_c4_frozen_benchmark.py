"""Regression test for v0.1.6 Commit 4: frozen CWE benchmark determinism and zero-FP gate."""

from __future__ import annotations

import importlib.util
from pathlib import Path


def test_frozen_cwe_benchmark_passes_with_zero_fps_and_full_determinism() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script_path = repo_root / "benchmarks" / "run_benchmark.py"
    corpus_path = repo_root / "benchmarks" / "frozen_cwe_corpus_v1.yaml"

    spec = importlib.util.spec_from_file_location("jamie_bench", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    res = mod.evaluate_corpus(corpus_path, runs=3)
    assert res["total_cases"] == 20
    assert res["deterministic_across_runs"] is True
    assert res["precision"] == 1.0
    assert res["recall"] == 1.0
    assert res["false_positive_rate"] == 0.0
