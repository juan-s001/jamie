"""Deterministic Python stdlib AST Quality Gate Oracle (syntax, complexity, bare-except checks)."""

from __future__ import annotations

import ast
from pathlib import Path

from jamie.core.schemas import StrictModel


class QualityCheckResult(StrictModel):
    name: str
    passed: bool
    detail: str


class ComplexityHotspot(StrictModel):
    file_path: str
    function_name: str
    line_number: int
    cc: int


class QualityGateReport(StrictModel):
    passed: bool
    checks: list[QualityCheckResult]
    max_cyclomatic_complexity: int
    syntax_errors: int
    hotspots: list[ComplexityHotspot] = []


def _cyclomatic_complexity(fn_node: ast.AST) -> int:
    complexity = 1
    for node in ast.walk(fn_node):
        if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
            complexity += 1
        elif isinstance(node, ast.BoolOp):
            complexity += max(0, len(node.values) - 1)
    return complexity


def _display_path(path: Path, base_dir: Path | None) -> str:
    if base_dir is None:
        return path.name
    try:
        return path.resolve().relative_to(base_dir.resolve()).as_posix()
    except ValueError:
        return path.name


class QualityGateOracle:
    """Evaluates Python files for syntax errors, cyclomatic complexity, and bare except blocks."""

    def evaluate_files(
        self,
        files: list[Path],
        *,
        max_complexity: int = 12,
        base_dir: Path | None = None,
    ) -> QualityGateReport:
        checks: list[QualityCheckResult] = []
        syntax_errors = 0
        highest_complexity = 0
        bare_excepts: list[str] = []
        over_complex: list[str] = []
        hotspots: list[ComplexityHotspot] = []

        for path in files:
            source = path.read_text(encoding="utf-8", errors="replace")
            try:
                tree = ast.parse(source, filename=str(path))
            except SyntaxError as exc:
                syntax_errors += 1
                checks.append(QualityCheckResult(name=f"syntax:{path.name}", passed=False, detail=str(exc)))
                continue

            rel = _display_path(path, base_dir)
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler) and node.type is None:
                    bare_excepts.append(f"{path.name}:{node.lineno}")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cc = _cyclomatic_complexity(node)
                    highest_complexity = max(highest_complexity, cc)
                    if cc > max_complexity:
                        over_complex.append(f"{path.name}:{node.name}(cc={cc})")
                        hotspots.append(
                            ComplexityHotspot(
                                file_path=rel,
                                function_name=node.name,
                                line_number=node.lineno,
                                cc=cc,
                            )
                        )

        hotspots.sort(key=lambda h: (-h.cc, h.file_path, h.line_number))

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
            hotspots=hotspots,
        )
