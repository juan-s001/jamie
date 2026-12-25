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


def _is_dynamic_path_expr(expr: ast.expr) -> bool:
    if _is_dynamic_string_expr(expr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
        return not isinstance(expr.right, ast.Constant)
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "join":
        # e.g., os.path.join(base, user_input)
        return any(not isinstance(a, ast.Constant) for a in expr.args[1:])
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "Path":
        return bool(expr.args) and (
            _is_dynamic_path_expr(expr.args[0])
            or any(not isinstance(a, ast.Constant) for a in expr.args[1:])
        )
    return False


def _has_shell_true(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _uses_shlex_quote(call: ast.Call) -> bool:
    nodes_to_scan: list[ast.AST] = list(call.args) + [kw.value for kw in call.keywords]
    for root in nodes_to_scan:
        for sub in ast.walk(root):
            if not isinstance(sub, ast.Call):
                continue
            if (
                isinstance(sub.func, ast.Attribute)
                and sub.func.attr == "quote"
                and isinstance(sub.func.value, ast.Name)
                and sub.func.value.id == "shlex"
            ):
                return True
            if isinstance(sub.func, ast.Name) and sub.func.id == "quote":
                return True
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
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
            if sub.func.attr in ("is_relative_to", "commonpath"):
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
                quoted = owner == "subprocess" and _uses_shlex_quote(node)
                findings.append(
                    StaticFinding(
                        file_path=rel,
                        sink_symbol=f"{owner}.{attr}",
                        line_number=lineno,
                        cwe="CWE-78",
                        severity="medium" if quoted else "high",
                        title=f"Shell command execution via {owner}.{attr}()",
                        summary=(
                            f"Shell invocation with shlex.quote() at {rel}:{lineno}; prefer argument lists with shell=False."
                            if quoted
                            else f"Shell invocation at {rel}:{lineno}; pass argument lists with shell=False."
                        ),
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

    return findings
