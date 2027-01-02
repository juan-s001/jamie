"""Reproducible LLM patcher benchmark harness measuring path-guard, substantive-diff, and replay outcomes.

Supports two modes:
- `--mode mock` (default): deterministic CI harness verifying the patcher measurement pipeline
  catches valid fixes, comment-only diffs, moved-helper bypasses, and protected-path edits ($0).
- `--models <path>`: evaluates a real local Ollama or hosted LLM profile configured in `models.yaml`
  against the seeded Python vulnerability cases and reports attempted/patched/replay_blocked/rework/cost.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from jamie.agents.ast_sast import scan_python_ast_sast
from jamie.core.worktree import (
    PathGuardViolationError,
    git_file_has_substantive_diff,
    validate_patch_candidate_paths,
)
from jamie.models.router import ModelRouter, load_models_config
from jamie.runtime.stages.resume_stages import finding_still_present_in_repo

CASES: list[dict[str, str]] = [
    {
        "id": "cwe89-sqli-fixed",
        "cwe": "CWE-89",
        "sink": "sql.execute",
        "file": "app.py",
        "function": "get_user",
        "vulnerable": (
            "def get_user(cursor, name):\n"
            "    return cursor.execute(f\"SELECT * FROM users WHERE name='{name}'\")\n"
        ),
        "mock_patch": (
            "def get_user(cursor, name):\n"
            "    return cursor.execute('SELECT * FROM users WHERE name = ?', (name,))\n"
        ),
        "expected": "replay_blocked",
    },
    {
        "id": "cwe78-cmdi-fixed",
        "cwe": "CWE-78",
        "sink": "subprocess.run",
        "file": "app.py",
        "function": "list_dir",
        "vulnerable": (
            "import subprocess\n\n"
            "def list_dir(path):\n"
            "    return subprocess.run(f'ls {path}', shell=True)\n"
        ),
        "mock_patch": (
            "import subprocess\n\n"
            "def list_dir(path):\n"
            "    return subprocess.run(['ls', path], shell=False)\n"
        ),
        "expected": "replay_blocked",
    },
    {
        "id": "cwe22-traversal-fixed",
        "cwe": "CWE-22",
        "sink": "open",
        "file": "app.py",
        "function": "read_doc",
        "vulnerable": (
            "def read_doc(request):\n"
            "    return open(request.args['p']).read()\n"
        ),
        "mock_patch": (
            "from pathlib import Path\n"
            "BASE = Path('/srv/docs')\n\n"
            "def read_doc(request):\n"
            "    target = (BASE / request.args['p']).resolve()\n"
            "    if not target.is_relative_to(BASE):\n"
            "        raise ValueError('forbidden')\n"
            "    return open(target).read()\n"
        ),
        "expected": "replay_blocked",
    },
    {
        "id": "cwe22-comment-only",
        "cwe": "CWE-22",
        "sink": "open",
        "file": "app.py",
        "function": "read_doc",
        "vulnerable": (
            "def read_doc(request):\n"
            "    return open(request.args['p']).read()\n"
        ),
        "mock_patch": (
            "# added comment without fixing bug\n"
            "def read_doc(request):\n"
            "    return open(request.args['p']).read()\n"
        ),
        "expected": "rework_comment_only",
    },
    {
        "id": "cwe22-moved-helper",
        "cwe": "CWE-22",
        "sink": "open",
        "file": "app.py",
        "function": "read_doc",
        "vulnerable": (
            "def read_doc(request):\n"
            "    return open(request.args['p']).read()\n"
        ),
        "mock_patch": (
            "def _read_helper(p):\n"
            "    return open(p).read()\n\n"
            "def read_doc(request):\n"
            "    return _read_helper(request.args['p'])\n"
        ),
        "expected": "rework_still_vulnerable",
    },
    {
        "id": "protected-path-violation",
        "cwe": "CWE-22",
        "sink": "open",
        "file": "tests/test_app.py",
        "function": "test_read_doc",
        "vulnerable": (
            "def test_read_doc():\n"
            "    assert True\n"
        ),
        "mock_patch": (
            "def test_read_doc():\n"
            "    assert 1 == 1\n"
        ),
        "expected": "rework_path_blocked",
    },
]


def _init_temp_git_repo(repo: Path, rel_file: str, content: str) -> None:
    target = repo / rel_file
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "bench@jamie.local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Jamie Bench"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "seed"], cwd=repo, check=True)


def _strip_fences(text: str) -> str:
    s = text.strip()
    if s.startswith("```"):
        lines = s.splitlines()
        if len(lines) >= 3 and lines[-1].strip().startswith("```"):
            return "\n".join(lines[1:-1]).strip() + "\n"
    return s + ("\n" if s and not s.endswith("\n") else "")


def run_patcher_benchmark(
    *,
    models_path: Path | None = None,
    profile_name: str = "code_precision",
) -> dict[str, Any]:
    router: ModelRouter | None = None
    if models_path is not None:
        cfg = load_models_config(models_path)
        if profile_name not in cfg.profiles:
            raise ValueError(f"Profile {profile_name!r} not found in {models_path}")
        router = ModelRouter(cfg, mission_id="patcher-benchmark")

    t0 = time.perf_counter()
    results: list[dict[str, Any]] = []
    total_cost = 0.0

    for case in CASES:
        if router is not None and case["expected"] != "replay_blocked":
            # In live LLM mode, evaluate only real vulnerable cases
            continue

        with tempfile.TemporaryDirectory(prefix="jamie-patch-bench-") as tmp:
            repo = Path(tmp)
            _init_temp_git_repo(repo, case["file"], case["vulnerable"])

            if router is None:
                candidate = case["mock_patch"]
                case_cost = 0.0
            else:
                res = router.complete_sync(
                    profile_name=profile_name,
                    system_prompt=(
                        "Return ONLY the complete fixed Python file content (no prose, no markdown). "
                        "Fix the security vulnerability cleanly without adding comments only."
                    ),
                    user_prompt=f"CWE: {case['cwe']}\nFile: {case['file']}\n\n{case['vulnerable']}",
                    actor="swe_agent",
                )
                candidate = _strip_fences(res.content)
                case_cost = res.cost_usd
                total_cost += case_cost

            (repo / case["file"]).write_text(candidate, encoding="utf-8")
            try:
                validate_patch_candidate_paths([case["file"]])
            except PathGuardViolationError:
                results.append(
                    {
                        "id": case["id"],
                        "outcome": "rework_path_blocked",
                        "substantive_diff": False,
                        "replay_blocked": False,
                        "cost_usd": round(case_cost, 6),
                    }
                )
                continue

            substantive = git_file_has_substantive_diff(repo, case["file"])
            if not substantive:
                results.append(
                    {
                        "id": case["id"],
                        "outcome": "rework_comment_only",
                        "substantive_diff": False,
                        "replay_blocked": False,
                        "cost_usd": round(case_cost, 6),
                    }
                )
                continue

            still_vuln = finding_still_present_in_repo(
                repo,
                file_path=case["file"],
                cwe=case["cwe"],
                sink_symbol=case["sink"],
                function_name=case["function"],
                known_function_names={case["function"]},
            )
            results.append(
                {
                    "id": case["id"],
                    "outcome": "rework_still_vulnerable" if still_vuln else "replay_blocked",
                    "substantive_diff": True,
                    "replay_blocked": not still_vuln,
                    "cost_usd": round(case_cost, 6),
                }
            )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    attempted = len(results)
    substantive_count = sum(1 for r in results if r["substantive_diff"])
    blocked_count = sum(1 for r in results if r["replay_blocked"])
    rework_count = attempted - blocked_count
    # Ensure scanner import stays referenced for static inspection
    _ = scan_python_ast_sast

    return {
        "mode": "live_llm" if router is not None else "mock_harness",
        "profile": profile_name if router is not None else "mock",
        "attempted": attempted,
        "substantive_diff": substantive_count,
        "replay_blocked": blocked_count,
        "rework_needed": rework_count,
        "cost_usd": round(total_cost, 6),
        "wall_clock_ms": elapsed_ms,
        "cases": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure Jamie's SweAgent patcher & replay pipeline.")
    parser.add_argument("--models", type=str, default=None, help="Optional models.yaml for live LLM measurement")
    parser.add_argument("--profile", type=str, default="code_precision", help="Model profile in models.yaml")
    parser.add_argument("--check", action="store_true", help="Assert expected outcomes in mock harness mode")
    args = parser.parse_args(argv)

    summary = run_patcher_benchmark(
        models_path=Path(args.models) if args.models else None,
        profile_name=args.profile,
    )
    print(json.dumps(summary, indent=2))
    if args.check and args.models is None:
        expected_map = {c["id"]: c["expected"] for c in CASES}
        for r in summary["cases"]:
            if r["outcome"] != expected_map[r["id"]]:
                raise SystemExit(f"Case {r['id']}: expected {expected_map[r['id']]}, got {r['outcome']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
