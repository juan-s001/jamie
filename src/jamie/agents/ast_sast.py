"""Pure Python stdlib AST static security analyzer (CWE-89, CWE-78, CWE-94, CWE-502, CWE-22)."""

from __future__ import annotations

import ast
from pathlib import Path

from jamie.core.schemas import StrictModel

_SUBPROCESS_FUNCS: frozenset[str] = frozenset({"run", "Popen", "call", "check_output", "check_call"})
_OS_CMD_FUNCS: frozenset[str] = frozenset({"system", "popen"})
_SAFE_YAML_LOADERS: frozenset[str] = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader"})
_PATH_IO_METHODS: frozenset[str] = frozenset({"read_text", "read_bytes", "write_text", "write_bytes", "open"})


class StaticFinding(StrictModel):
    file_path: str
    sink_symbol: str
    line_number: int
    cwe: str
    severity: str
    title: str
    summary: str
    function_name: str = ""


def _enclosing_function_for_line(tree: ast.AST, lineno: int) -> str:
    """Return the innermost enclosing function/method name for `lineno`, or '' for module scope."""
    best_name = ""
    best_span = 10**9
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = getattr(node, "lineno", 0)
            end = getattr(node, "end_lineno", start) or start
            if start <= lineno <= end:
                span = end - start
                if span < best_span:
                    best_span = span
                    best_name = node.name
    return best_name


def _is_dynamic_string_expr(expr: ast.expr) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "format"
    ):
        return True
    return False


def _is_path_constructor_call(expr: ast.expr) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    if isinstance(expr.func, ast.Name) and expr.func.id == "Path":
        return True
    if isinstance(expr.func, ast.Attribute) and expr.func.attr == "Path":
        return True
    return False


def _is_request_input_call(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "get":
        target = expr.func.value
        if isinstance(target, ast.Attribute) and target.attr in ("args", "form", "values", "params", "headers"):
            return True
    return False


def _is_basename_sanitized(expr: ast.expr) -> bool:
    """Return True if `expr` strips directory components via basename(), secure_filename(), or Path(...).name."""
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Attribute) and expr.func.attr in ("basename", "secure_filename"):
            return True
        if isinstance(expr.func, ast.Name) and expr.func.id in ("basename", "secure_filename"):
            return True
    if isinstance(expr, ast.Attribute) and expr.attr == "name" and _is_path_constructor_call(expr.value):
        return True
    return False


def _is_dynamic_path_expr(expr: ast.expr) -> bool:
    if _is_basename_sanitized(expr):
        return False
    if _is_dynamic_string_expr(expr):
        return True
    if isinstance(expr, ast.Subscript):
        return True
    if _is_request_input_call(expr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
        return not isinstance(expr.right, ast.Constant) and not _is_basename_sanitized(expr.right)
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "join":
        # e.g., os.path.join(base, user_input)
        return any(not isinstance(a, ast.Constant) and not _is_basename_sanitized(a) for a in expr.args[1:])
    if _is_path_constructor_call(expr):
        assert isinstance(expr, ast.Call)
        return bool(expr.args) and (
            _is_dynamic_path_expr(expr.args[0])
            or any(not isinstance(a, ast.Constant) and not _is_basename_sanitized(a) for a in expr.args[1:])
        )
    return False


def _has_shell_true(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _is_shlex_quote_call(expr: ast.expr) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    if (
        isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "quote"
        and isinstance(expr.func.value, ast.Name)
        and expr.func.value.id == "shlex"
    ):
        return True
    if isinstance(expr.func, ast.Name) and expr.func.id == "quote":
        return True
    return False


def _all_dynamic_parts_shlex_quoted(expr: ast.expr) -> bool:
    """Return True iff every non-constant operand in a shell command expression is wrapped in shlex.quote()."""
    if isinstance(expr, ast.Constant):
        return True
    if _is_shlex_quote_call(expr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _all_dynamic_parts_shlex_quoted(expr.left) and _all_dynamic_parts_shlex_quoted(expr.right)
    if isinstance(expr, ast.JoinedStr):
        return all(
            isinstance(part, ast.Constant)
            or (isinstance(part, ast.FormattedValue) and _all_dynamic_parts_shlex_quoted(part.value))
            for part in expr.values
        )
    return False


def _is_safe_yaml_load(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader":
            name = kw.value.attr if isinstance(kw.value, ast.Attribute) else (kw.value.id if isinstance(kw.value, ast.Name) else "")
            if name in _SAFE_YAML_LOADERS:
                return True
    return False


def _scope_has_path_guard(scope_node: ast.AST) -> bool:
    for sub in ast.walk(scope_node):
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Attribute) and sub.func.attr in (
                "is_relative_to",
                "commonpath",
                "basename",
                "secure_filename",
            ):
                return True
            if isinstance(sub.func, ast.Name) and sub.func.id in ("basename", "secure_filename"):
                return True
        if isinstance(sub, ast.Attribute) and sub.attr == "name" and _is_path_constructor_call(sub.value):
            return True
    return False


def _iter_calls_with_scope(tree: ast.Module) -> list[tuple[ast.Call, ast.AST]]:
    """Yield each ast.Call paired with its innermost enclosing function (or module)."""
    result: list[tuple[ast.Call, ast.AST]] = []

    def _visit(node: ast.AST, current_scope: ast.AST) -> None:
        next_scope = node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else current_scope
        if isinstance(node, ast.Call):
            result.append((node, next_scope))
        for child in ast.iter_child_nodes(node):
            _visit(child, next_scope)

    _visit(tree, tree)
    return result


def scan_python_ast_sast(repo_root: Path) -> list[StaticFinding]:
    """Scan Python files under `repo_root` for common high-risk AST patterns."""
    findings: list[StaticFinding] = []
    for py_file in sorted(repo_root.rglob("*.py")):
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        rel = py_file.relative_to(repo_root).as_posix()

        for node, scope in _iter_calls_with_scope(tree):
            lineno = getattr(node, "lineno", 1)

            # CWE-94: eval / exec
            if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                findings.append(
                    StaticFinding(
                        file_path=rel,
                        sink_symbol=node.func.id,
                        line_number=lineno,
                        cwe="CWE-94",
                        severity="critical",
                        title=f"Dynamic code execution via {node.func.id}()",
                        summary=f"Call to {node.func.id}() at {rel}:{lineno} allows arbitrary code execution.",
                    )
                )
                continue

            # CWE-22: open() with dynamic path expression and no containment guard in scope
            if isinstance(node.func, ast.Name) and node.func.id == "open":
                if node.args and _is_dynamic_path_expr(node.args[0]) and not _scope_has_path_guard(scope):
                    findings.append(
                        StaticFinding(
                            file_path=rel,
                            sink_symbol="open",
                            line_number=lineno,
                            cwe="CWE-22",
                            severity="high",
                            title="Potential path traversal in open()",
                            summary=(
                                f"Dynamic path passed to open() at {rel}:{lineno} without "
                                "is_relative_to()/commonpath() containment check."
                            ),
                        )
                    )
                continue

            # CWE-22: send_file() with dynamic or unguarded path argument
            if (isinstance(node.func, ast.Name) and node.func.id == "send_file") or (
                isinstance(node.func, ast.Attribute) and node.func.attr == "send_file"
            ):
                if (
                    node.args
                    and (_is_dynamic_path_expr(node.args[0]) or isinstance(node.args[0], ast.Name))
                    and not _scope_has_path_guard(scope)
                ):
                    findings.append(
                        StaticFinding(
                            file_path=rel,
                            sink_symbol="send_file",
                            line_number=lineno,
                            cwe="CWE-22",
                            severity="high",
                            title="Potential path traversal in send_file()",
                            summary=(
                                f"Unguarded path passed to send_file() at {rel}:{lineno}; "
                                "use send_from_directory() or verify is_relative_to()."
                            ),
                        )
                    )
                continue

            if not isinstance(node.func, ast.Attribute):
                continue

            attr = node.func.attr
            owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""

            # CWE-22: Path(...).read_text()/write_text()/open() with dynamic path and no guard
            if attr in _PATH_IO_METHODS and _is_dynamic_path_expr(node.func.value) and not _scope_has_path_guard(scope):
                findings.append(
                    StaticFinding(
                        file_path=rel,
                        sink_symbol=f"Path.{attr}",
                        line_number=lineno,
                        cwe="CWE-22",
                        severity="high",
                        title=f"Potential path traversal in Path.{attr}()",
                        summary=(
                            f"Dynamic Path expression in .{attr}() at {rel}:{lineno} without "
                            "is_relative_to()/commonpath() containment check."
                        ),
                    )
                )
                continue

            # CWE-89: dynamic SQL in .execute() / .executemany()
            if attr in ("execute", "executemany") and node.args and _is_dynamic_string_expr(node.args[0]):
                findings.append(
                    StaticFinding(
                        file_path=rel,
                        sink_symbol=f"sql.{attr}",
                        line_number=lineno,
                        cwe="CWE-89",
                        severity="high",
                        title=f"Dynamic SQL query passed to .{attr}()",
                        summary=f"String-formatted or concatenated SQL at {rel}:{lineno}; use parameterized queries.",
                    )
                )

            # CWE-78: subprocess(..., shell=True) or os.system / os.popen
            elif (owner == "subprocess" and attr in _SUBPROCESS_FUNCS and _has_shell_true(node)) or (
                owner == "os" and attr in _OS_CMD_FUNCS
            ):
                if owner == "subprocess" and node.args and _all_dynamic_parts_shlex_quoted(node.args[0]):
                    continue
                findings.append(
                    StaticFinding(
                        file_path=rel,
                        sink_symbol=f"{owner}.{attr}",
                        line_number=lineno,
                        cwe="CWE-78",
                        severity="high",
                        title=f"Shell command execution via {owner}.{attr}()",
                        summary=f"Shell invocation at {rel}:{lineno}; pass argument lists with shell=False.",
                    )
                )

            # CWE-502: unsafe yaml.load or pickle.load/loads
            elif (owner == "yaml" and attr == "load" and not _is_safe_yaml_load(node)) or (
                owner == "pickle" and attr in ("load", "loads")
            ):
                findings.append(
                    StaticFinding(
                        file_path=rel,
                        sink_symbol=f"{owner}.{attr}",
                        line_number=lineno,
                        cwe="CWE-502",
                        severity="high",
                        title=f"Unsafe deserialization via {owner}.{attr}()",
                        summary=f"Unsafe loader at {rel}:{lineno}; use yaml.safe_load or JSON.",
                    )
                )

        from jamie.agents.sast_rules import run_registered_rules

        findings.extend(run_registered_rules(rel, tree, StaticFinding))
        for idx, sf in enumerate(findings):
            if sf.file_path == rel and not sf.function_name:
                fn_name = _enclosing_function_for_line(tree, sf.line_number)
                if fn_name:
                    findings[idx] = sf.model_copy(update={"function_name": fn_name})

    return findings
