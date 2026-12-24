"""Deterministic Python stdlib AST Quality Gate Oracle (syntax, complexity, bare-except checks)."""

from __future__ import annotations

import ast
from pathlib import Path

from jamie.core.schemas import StrictModel


class QualityCheckResult(StrictModel):
    name: str
    passed: bool
    detail: str


class QualityGateReport(StrictModel):
    passed: bool
    checks: list[QualityCheckResult]
    max_cyclomatic_complexity: int
    syntax_errors: int


def _cyclomatic_complexity(fn_node: ast.AST) -> int:
    complexity = 1
    for node in ast.walk(fn_node):
        if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
            complexity += 1
        elif isinstance(node, ast.BoolOp):
            complexity += max(0, len(node.values) - 1)
    return complexity


class QualityGateOracle:
    """Evaluates Python files for syntax errors, cyclomatic complexity, and bare except blocks."""

    def evaluate_files(
        self,
        files: list[Path],
        *,
        max_complexity: int = 12,
    ) -> QualityGateReport:
        checks: list[QualityCheckResult] = []
        syntax_errors = 0
        highest_complexity = 0
        bare_excepts: list[str] = []
        over_complex: list[str] = []

        for path in files:
            source = path.read_text(encoding="utf-8", errors="replace")
            try:
                tree = ast.parse(source, filename=str(path))
            except SyntaxError as exc:
                syntax_errors += 1
                checks.append(QualityCheckResult(name=f"syntax:{path.name}", passed=False, detail=str(exc)))
                continue

            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler) and node.type is None:
                    bare_excepts.append(f"{path.name}:{node.lineno}")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cc = _cyclomatic_complexity(node)
                    highest_complexity = max(highest_complexity, cc)
                    if cc > max_complexity:
                        over_complex.append(f"{path.name}:{node.name}(cc={cc})")

        checks.append(
            QualityCheckResult(
                name="syntax",
                passed=syntax_errors == 0,
                detail="All files parsed cleanly" if syntax_errors == 0 else f"{syntax_errors} syntax error(s)",
            )
        )
        checks.append(
            QualityCheckResult(
                name="no_bare_except",
                passed=len(bare_excepts) == 0,
                detail="No bare except blocks" if not bare_excepts else f"Bare except at {', '.join(bare_excepts)}",
            )
        )
        checks.append(
            QualityCheckResult(
                name="cyclomatic_complexity",
                passed=len(over_complex) == 0,
                detail=(
                    f"Max complexity {highest_complexity} <= {max_complexity}"
                    if not over_complex
                    else f"Exceeded limit ({max_complexity}): {', '.join(over_complex)}"
                ),
            )
        )

        passed = all(c.passed for c in checks)
        return QualityGateReport(
            passed=passed,
            checks=checks,
            max_cyclomatic_complexity=highest_complexity,
            syntax_errors=syntax_errors,
        )
