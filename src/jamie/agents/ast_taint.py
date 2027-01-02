"""Lightweight 1-hop intra-file interprocedural taint tracking for Python AST SAST."""

from __future__ import annotations

import ast
from collections.abc import Callable
from typing import TypeVar

T = TypeVar("T")

_PATH_IO_METHODS: frozenset[str] = frozenset({"read_text", "read_bytes", "write_text", "write_bytes", "open"})
_SUBPROCESS_FUNCS: frozenset[str] = frozenset({"run", "Popen", "call", "check_output", "check_call"})
_OS_CMD_FUNCS: frozenset[str] = frozenset({"system", "popen"})


def _is_name_or_tainted(expr: ast.expr, names: set[str]) -> bool:
    return isinstance(expr, ast.Name) and expr.id in names


def _is_tainted_expr(
    expr: ast.expr,
    tainted_vars: set[str],
    is_dynamic_path: Callable[[ast.expr], bool],
    is_basename_sanitized: Callable[[ast.expr], bool],
) -> bool:
    if is_basename_sanitized(expr):
        return False
    if _is_name_or_tainted(expr, tainted_vars):
        return True
    return is_dynamic_path(expr)


def _collect_tainted_vars(
    scope: ast.AST,
    is_dynamic_path: Callable[[ast.expr], bool],
    is_basename_sanitized: Callable[[ast.expr], bool],
) -> set[str]:
    """Collect local variable names assigned from dynamic/request-controlled expressions."""
    tainted: set[str] = set()
    for node in ast.walk(scope):
        if isinstance(node, ast.Assign) and _is_tainted_expr(
            node.value, tainted, is_dynamic_path, is_basename_sanitized
        ):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    tainted.add(tgt.id)
    return tainted


def _alias_set_for_param(fn: ast.FunctionDef | ast.AsyncFunctionDef, param_name: str) -> set[str]:
    aliases: set[str] = {param_name}
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name) and node.value.id in aliases:
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    aliases.add(tgt.id)
    return aliases


def _name_sink_for_aliases(call: ast.Call, aliases: set[str], lineno: int) -> tuple[str, str, int] | None:
    if not (isinstance(call.func, ast.Name) and call.args and _is_name_or_tainted(call.args[0], aliases)):
        return None
    if call.func.id == "open":
        return ("CWE-22", "open", lineno)
    if call.func.id == "send_file":
        return ("CWE-22", "send_file", lineno)
    return None


def _attr_sink_for_aliases(
    call: ast.Call,
    aliases: set[str],
    lineno: int,
    has_shell_true: Callable[[ast.Call], bool],
) -> tuple[str, str, int] | None:
    if not isinstance(call.func, ast.Attribute):
        return None
    attr = call.func.attr
    owner = call.func.value.id if isinstance(call.func.value, ast.Name) else ""
    if attr in _PATH_IO_METHODS and _is_name_or_tainted(call.func.value, aliases):
        return ("CWE-22", f"Path.{attr}", lineno)
    if not (call.args and _is_name_or_tainted(call.args[0], aliases)):
        return None
    if attr in ("execute", "executemany"):
        return ("CWE-89", f"sql.{attr}", lineno)
    if owner == "os" and attr in _OS_CMD_FUNCS:
        return ("CWE-78", f"os.{attr}", lineno)
    if owner == "subprocess" and attr in _SUBPROCESS_FUNCS and has_shell_true(call):
        return ("CWE-78", f"subprocess.{attr}", lineno)
    return None


def _call_sink_for_aliases(
    call: ast.Call,
    aliases: set[str],
    has_shell_true: Callable[[ast.Call], bool],
) -> tuple[str, str, int] | None:
    lineno = getattr(call, "lineno", 1)
    return _name_sink_for_aliases(call, aliases, lineno) or _attr_sink_for_aliases(call, aliases, lineno, has_shell_true)


def _build_helper_sink_map(
    tree: ast.Module,
    scope_has_path_guard: Callable[[ast.AST], bool],
    has_shell_true: Callable[[ast.Call], bool],
) -> dict[str, list[tuple[int, str, str, str, int]]]:
    """Map helper function name -> list of (param_idx, param_name, cwe, sink_symbol, sink_lineno)."""
    sink_map: dict[str, list[tuple[int, str, str, str, int]]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        params = [a.arg for a in node.args.args]
        if not params:
            continue
        guarded_path = scope_has_path_guard(node)
        hits: list[tuple[int, str, str, str, int]] = []
        for idx, pname in enumerate(params):
            if pname in ("self", "cls"):
                continue
            aliases = _alias_set_for_param(node, pname)
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Call):
                    continue
                sink = _call_sink_for_aliases(sub, aliases, has_shell_true)
                if sink is None:
                    continue
                cwe, symbol, sink_line = sink
                if cwe == "CWE-22" and guarded_path:
                    continue
                hits.append((idx, pname, cwe, symbol, sink_line))
        if hits:
            sink_map[node.name] = hits
    return sink_map


def find_interprocedural_findings(
    *,
    tree: ast.Module,
    rel: str,
    calls_with_scope: list[tuple[ast.Call, ast.AST]],
    finding_cls: Callable[..., T],
    is_dynamic_path: Callable[[ast.expr], bool],
    is_basename_sanitized: Callable[[ast.expr], bool],
    scope_has_path_guard: Callable[[ast.AST], bool],
    has_shell_true: Callable[[ast.Call], bool],
) -> list[T]:
    """Detect 1-hop tainted arguments flowing into helper function parameters that reach unguarded sinks."""
    sink_map = _build_helper_sink_map(tree, scope_has_path_guard, has_shell_true)
    if not sink_map:
        return []

    findings: list[T] = []
    seen: set[tuple[str, str, int]] = set()
    tainted_cache: dict[int, set[str]] = {}

    for call, scope in calls_with_scope:
        if not isinstance(call.func, ast.Name):
            continue
        callee = call.func.id
        entries = sink_map.get(callee)
        if not entries:
            continue
        scope_id = id(scope)
        if scope_id not in tainted_cache:
            tainted_cache[scope_id] = _collect_tainted_vars(scope, is_dynamic_path, is_basename_sanitized)
        tainted_vars = tainted_cache[scope_id]

        for param_idx, pname, cwe, symbol, sink_line in entries:
            if param_idx >= len(call.args):
                continue
            arg = call.args[param_idx]
            if not _is_tainted_expr(arg, tainted_vars, is_dynamic_path, is_basename_sanitized):
                continue
            key = (callee, cwe, sink_line)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                finding_cls(
                    file_path=rel,
                    sink_symbol=symbol,
                    line_number=sink_line,
                    cwe=cwe,
                    severity="high",
                    title=f"Tainted argument passed to helper {callee}({pname}) reaching {symbol}()",
                    summary=(
                        f"Caller passes tainted value to {callee}() at {rel}:{getattr(call, 'lineno', 1)}, "
                        f"reaching unguarded {symbol}() at {rel}:{sink_line}."
                    ),
                    function_name=callee,
                )
            )
    return findings
