"""Diff-scoped Python stdlib AST mutation testing (§5.3, <=25 mutants, 60s budget)."""

from __future__ import annotations

import ast
import copy
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from jamie.core.schemas import StrictModel


@dataclass(frozen=True)
class Mutant:
    mutant_id: int
    lineno: int
    operator: str
    mutated_source: str


class MutationReport(StrictModel):
    total: int
    killed: int
    survived: int
    score: float
    timed_out: bool = False


_CMP_SWAPS: dict[type[ast.cmpop], tuple[type[ast.cmpop], str]] = {
    ast.Eq: (ast.NotEq, "eq_to_neq"),
    ast.NotEq: (ast.Eq, "neq_to_eq"),
    ast.Lt: (ast.LtE, "lt_to_lte"),
    ast.LtE: (ast.Lt, "lte_to_lt"),
    ast.Gt: (ast.GtE, "gt_to_gte"),
    ast.GtE: (ast.Gt, "gte_to_gt"),
    ast.In: (ast.NotIn, "in_to_notin"),
    ast.NotIn: (ast.In, "notin_to_in"),
}


def generate_ast_mutants(
    source: str,
    *,
    changed_lines: set[int] | None = None,
    max_mutants: int = 25,
) -> list[Mutant]:
    """Generate deterministic diff-scoped AST mutants for Python source code."""
    tree = ast.parse(source)
    candidates: list[tuple[int, str, Callable[[ast.AST], None]]] = []

    for idx, node in enumerate(ast.walk(tree)):
        lineno = getattr(node, "lineno", None)
        if lineno is None:
            continue
        if changed_lines is not None and lineno not in changed_lines:
            continue

        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            op_type = type(node.ops[0])
            if op_type in _CMP_SWAPS:
                new_op_cls, op_name = _CMP_SWAPS[op_type]
                candidates.append((lineno, op_name, _make_compare_mutator(idx, new_op_cls)))

        elif isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                candidates.append((lineno, "and_to_or", _make_boolop_mutator(idx, ast.Or)))
            elif isinstance(node.op, ast.Or):
                candidates.append((lineno, "or_to_and", _make_boolop_mutator(idx, ast.And)))

        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            op_name = "true_to_false" if node.value else "false_to_true"
            candidates.append((lineno, op_name, _make_bool_const_mutator(idx, not node.value)))

        elif isinstance(node, ast.If):
            candidates.append((lineno, "invert_if_guard", _make_if_mutator(idx)))

    candidates.sort(key=lambda item: (item[0], item[1]))
    mutants: list[Mutant] = []
    for m_idx, (lineno, op_name, mutator) in enumerate(candidates[:max_mutants], start=1):
        cloned = copy.deepcopy(tree)
        mutator(cloned)
        ast.fix_missing_locations(cloned)
        mutants.append(
            Mutant(
                mutant_id=m_idx,
                lineno=lineno,
                operator=op_name,
                mutated_source=ast.unparse(cloned),
            )
        )
    return mutants


def _node_at(tree: ast.AST, target_idx: int) -> ast.AST:
    for idx, node in enumerate(ast.walk(tree)):
        if idx == target_idx:
            return node
    raise IndexError(f"AST node index {target_idx} out of range")


def _make_compare_mutator(node_idx: int, new_op_cls: type[ast.cmpop]) -> Callable[[ast.AST], None]:
    def _apply(tree: ast.AST) -> None:
        node = _node_at(tree, node_idx)
        assert isinstance(node, ast.Compare)
        node.ops[0] = new_op_cls()

    return _apply


def _make_boolop_mutator(node_idx: int, new_op_cls: type[ast.boolop]) -> Callable[[ast.AST], None]:
    def _apply(tree: ast.AST) -> None:
        node = _node_at(tree, node_idx)
        assert isinstance(node, ast.BoolOp)
        node.op = new_op_cls()

    return _apply


def _make_bool_const_mutator(node_idx: int, new_value: bool) -> Callable[[ast.AST], None]:
    def _apply(tree: ast.AST) -> None:
        node = _node_at(tree, node_idx)
        assert isinstance(node, ast.Constant)
        node.value = new_value

    return _apply


def _make_if_mutator(node_idx: int) -> Callable[[ast.AST], None]:
    def _apply(tree: ast.AST) -> None:
        node = _node_at(tree, node_idx)
        assert isinstance(node, ast.If)
        node.test = ast.UnaryOp(op=ast.Not(), operand=node.test)

    return _apply


def run_mutation_check(
    source_path: Path,
    test_runner: Callable[[str], bool],
    *,
    changed_lines: set[int] | None = None,
    max_mutants: int = 25,
    timeout_s: float = 60.0,
) -> MutationReport:
    """Run diff-scoped AST mutation testing against `test_runner`.

    `test_runner(mutated_source)` returns True if tests still PASS (mutant survived)
    and False if tests FAIL (mutant killed).
    """
    source = source_path.read_text(encoding="utf-8")
    mutants = generate_ast_mutants(source, changed_lines=changed_lines, max_mutants=max_mutants)
    if not mutants:
        return MutationReport(total=0, killed=0, survived=0, score=1.0, timed_out=False)

    start = time.monotonic()
    killed = 0
    survived = 0
    timed_out = False

    for mutant in mutants:
        if time.monotonic() - start > timeout_s:
            timed_out = True
            break
        tests_passed = test_runner(mutant.mutated_source)
        if tests_passed:
            survived += 1
        else:
            killed += 1

    evaluated = killed + survived
    score = (killed / evaluated) if evaluated > 0 else 0.0
    return MutationReport(
        total=evaluated,
        killed=killed,
        survived=survived,
        score=round(score, 4),
        timed_out=timed_out,
    )
