"""Reproducible deterministic benchmark runner for Jamie's frozen CWE corpus."""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from jamie.agents.ast_sast import scan_python_ast_sast
from jamie.agents.phase1 import SecurityEngineerAgent
from jamie.core.blackboard import Blackboard
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe


def evaluate_corpus(corpus_path: Path, *, runs: int = 5) -> dict[str, Any]:
    raw_bytes = corpus_path.read_bytes()
    corpus_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    doc = yaml.safe_load(raw_bytes.decode("utf-8"))
    cases: list[dict[str, Any]] = list(doc["cases"])
    roe = load_roe(Path(__file__).resolve().parents[1] / "configs" / "roe.lab.yaml")

    run_fingerprints: list[str] = []
    run_durations_ms: list[float] = []
    last_per_cwe: dict[str, dict[str, int]] = {}
    last_totals = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}

    for _ in range(runs):
        t0 = time.perf_counter()
        per_cwe: dict[str, dict[str, int]] = {}
        totals = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
        outcomes: list[tuple[str, bool]] = []

        with tempfile.TemporaryDirectory(prefix="jamie-bench-") as tmp:
            tmp_root = Path(tmp)
            bb = Blackboard(tmp_root / "bench.db")
            try:
                policy = PolicyEngine(roe, blackboard=bb)
                sec = SecurityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
                for idx, case in enumerate(cases):
                    case_dir = tmp_root / f"case_{idx:03d}"
                    case_dir.mkdir()
                    (case_dir / "sample.py").write_text(str(case["code"]), encoding="utf-8")

                    target_cwe = str(case["cwe"])
                    expected = bool(case["expected_finding"])
                    if target_cwe == "CWE-862":
                        found_cwes = {c.cwe for c in sec.scan_unauthenticated_routes(case_dir)}
                    else:
                        found_cwes = {f.cwe for f in scan_python_ast_sast(case_dir)}
                    detected = target_cwe in found_cwes
                    outcomes.append((str(case["case_id"]), detected))

                    bucket = per_cwe.setdefault(target_cwe, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
                    if expected and detected:
                        bucket["tp"] += 1
                        totals["tp"] += 1
                    elif expected and not detected:
                        bucket["fn"] += 1
                        totals["fn"] += 1
                    elif not expected and detected:
                        bucket["fp"] += 1
                        totals["fp"] += 1
                    else:
                        bucket["tn"] += 1
                        totals["tn"] += 1
            finally:
                bb.close()

        run_durations_ms.append(round((time.perf_counter() - t0) * 1000.0, 2))
        run_fingerprints.append(hashlib.sha256(json.dumps(outcomes).encode("utf-8")).hexdigest())
        last_per_cwe = per_cwe
        last_totals = totals

    tp, fp, tn, fn = last_totals["tp"], last_totals["fp"], last_totals["tn"], last_totals["fn"]
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0

    return {
        "corpus_name": doc["name"],
        "corpus_version": doc["version"],
        "corpus_sha256": corpus_sha256,
        "total_cases": len(cases),
        "runs": runs,
        "deterministic_across_runs": len(set(run_fingerprints)) == 1,
        "totals": last_totals,
        "precision": precision,
        "recall": recall,
        "false_positive_rate": fpr,
        "median_wall_clock_ms": sorted(run_durations_ms)[len(run_durations_ms) // 2],
        "per_cwe": last_per_cwe,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Jamie frozen CWE benchmark")
    parser.add_argument(
        "--corpus",
        type=Path,
        default=Path(__file__).resolve().parent / "frozen_cwe_corpus_v1.yaml",
    )
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--check", action="store_true", help="Fail non-zero if precision/recall < 1.0 or FP > 0")
    args = parser.parse_args()

    res = evaluate_corpus(args.corpus, runs=args.runs)
    print(json.dumps(res, indent=2))
    if args.check:
        if not res["deterministic_across_runs"] or res["precision"] < 1.0 or res["recall"] < 1.0 or res["false_positive_rate"] > 0.0:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
