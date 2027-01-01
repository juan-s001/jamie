"""Commit 1 (v0.3.0) permanent code-quality gate: assert 0 functions with CC >= 20 in `src/jamie/`."""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "jamie"


def _cyclomatic_complexity(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    score = 1
    for node in ast.walk(fn):
        if isinstance(
            node,
            (
                ast.If,
                ast.While,
                ast.For,
                ast.AsyncFor,
                ast.ExceptHandler,
                ast.With,
                ast.AsyncWith,
                ast.IfExp,
                ast.comprehension,
            ),
        ):
            score += 1
        elif isinstance(node, ast.BoolOp):
            score += len(node.values) - 1
    return score


def test_zero_functions_with_cyclomatic_complexity_gte_20() -> None:
    offenders: list[str] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cc = _cyclomatic_complexity(node)
                if cc >= 20:
                    rel = py_file.relative_to(SRC_ROOT.parents[1]).as_posix()
                    offenders.append(f"CC={cc} {rel}:{node.lineno} {node.name}")
    assert not offenders, "Functions with CC >= 20 found:\n" + "\n".join(sorted(offenders))
