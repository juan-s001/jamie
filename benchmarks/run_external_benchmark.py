"""Runner for the 50-case external Python CWE evaluation corpus (`benchmarks/external/external_python_cwe50_v1.yaml`).

Reports honest precision, recall, FP rate, per-CWE breakdown, and explicit named misses (FN/FP).
Gated in CI with `--check` (`recall >= 0.80` and `false_positive_rate <= 0.10`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from jamie.agents.ast_routes import discover_python_routes
from jamie.agents.ast_sast import scan_python_ast_sast

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CORPUS = REPO_ROOT / "benchmarks" / "external" / "external_python_cwe50_v1.yaml"


def _evaluate_case(case: dict[str, Any]) -> bool:
    cwe = str(case["cwe"])
    with tempfile.TemporaryDirectory(prefix="jamie-ext-bench-") as tmp:
        root = Path(tmp)
        (root / str(case["filename"])).write_text(str(case["code"]), encoding="utf-8")
        if cwe == "CWE-862":
            routes = discover_python_routes(root)
            return any(
                (not r.has_auth_decorator) and not r.route_path.startswith("/health")
                for r in routes
            )
        findings = scan_python_ast_sast(root)
        return any(f.cwe == cwe for f in findings)


def run_external_benchmark(corpus_path: Path = DEFAULT_CORPUS) -> dict[str, Any]:
    raw_bytes = corpus_path.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    doc = yaml.safe_load(raw_bytes.decode("utf-8"))
    cases = list(doc["cases"])

    t0 = time.perf_counter()
    tp = fp = tn = fn = 0
    per_cwe: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
    missed_cases: list[dict[str, str]] = []
    false_positive_cases: list[dict[str, str]] = []

    for case in cases:
        cid = str(case["id"])
        cwe = str(case["cwe"])
        expected = bool(case["expected_vulnerable"])
        detected = _evaluate_case(case)
        if expected and detected:
            tp += 1
            per_cwe[cwe]["tp"] += 1
        elif expected and not detected:
            fn += 1
            per_cwe[cwe]["fn"] += 1
            missed_cases.append({"id": cid, "cwe": cwe, "filename": str(case["filename"])})
        elif (not expected) and detected:
            fp += 1
            per_cwe[cwe]["fp"] += 1
            false_positive_cases.append({"id": cid, "cwe": cwe, "filename": str(case["filename"])})
        else:
            tn += 1
            per_cwe[cwe]["tn"] += 1

    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
    fp_rate = round(fp / (fp + tn), 4) if (fp + tn) else 0.0

    return {
        "corpus_id": str(doc["corpus_id"]),
        "corpus_sha256": sha256,
        "total_cases": len(cases),
        "vulnerable_cases": tp + fn,
        "safe_cases": tn + fp,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "false_positive_rate": fp_rate,
        "wall_clock_ms": wall_ms,
        "per_cwe": dict(sorted(per_cwe.items())),
        "missed_cases": missed_cases,
        "false_positive_cases": false_positive_cases,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 50-case external Python CWE benchmark")
    parser.add_argument("--corpus", type=str, default=str(DEFAULT_CORPUS))
    parser.add_argument("--check", action="store_true", help="Gate recall >= 0.80 and FP rate <= 0.10")
    args = parser.parse_args()

    res = run_external_benchmark(Path(args.corpus))
    print(json.dumps(res, indent=2))
    if args.check:
        if res["total_cases"] != 50 or res["vulnerable_cases"] != 25 or res["safe_cases"] != 25:
            return 1
        if res["recall"] < 0.80 or res["false_positive_rate"] > 0.10:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
