"""Stdlib Python AST route and authorization decorator inventory for IDOR/authz discovery."""

from __future__ import annotations

import ast
from pathlib import Path

from jamie.core.schemas import StrictModel

_ROUTE_DECORATOR_ATTRS: frozenset[str] = frozenset({"route", "get", "post", "put", "patch", "delete"})
_AUTH_DECORATOR_KEYWORDS: tuple[str, ...] = ("auth", "login_required", "permission", "role", "require_")


class RouteInventoryItem(StrictModel):
    file_path: str
    function_name: str
    line_start: int
    route_path: str
    auth_decorators: list[str]
    has_auth_decorator: bool


def _decorator_name(dec: ast.expr) -> str:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Name):
        return target.id
    return ""


def _extract_route_path(dec: ast.expr) -> str | None:
    if not isinstance(dec, ast.Call):
        return None
    name = _decorator_name(dec)
    if name not in _ROUTE_DECORATOR_ATTRS:
        return None
    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
        return dec.args[0].value
    for kw in dec.keywords:
        if kw.arg in ("rule", "path") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return None


_HTTP_HANDLER_METHODS: frozenset[str] = frozenset({"do_GET", "do_POST", "do_PUT", "do_PATCH", "do_DELETE"})


def _extract_http_server_routes(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[list[tuple[str, int]], bool]:
    """Detect `path == '/api/...'` or `path.startswith('/api/...')` branches in stdlib http.server handlers."""
    routes: list[tuple[str, int]] = []
    source_tokens: list[str] = []
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            source_tokens.append(sub.value.lower())
        if isinstance(sub, ast.Compare):
            for comp in sub.comparators:
                if isinstance(comp, ast.Constant) and isinstance(comp.value, str) and comp.value.startswith("/api/"):
                    routes.append((comp.value, getattr(sub, "lineno", fn_node.lineno)))
        elif (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and sub.func.attr == "startswith"
            and sub.args
            and isinstance(sub.args[0], ast.Constant)
            and isinstance(sub.args[0].value, str)
            and sub.args[0].value.startswith("/api/")
        ):
            routes.append((sub.args[0].value, getattr(sub, "lineno", fn_node.lineno)))

    has_auth_check = any(tok in ("authorization", "x-api-key", "bearer") for tok in source_tokens)
    return routes, has_auth_check


def discover_python_routes(repo_root: Path) -> list[RouteInventoryItem]:
    """Walk Python files under `repo_root` and inventory decorator and http.server routes + auth checks."""
    items: list[RouteInventoryItem] = []
    for py_file in sorted(repo_root.rglob("*.py")):
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        rel = py_file.relative_to(repo_root).as_posix()
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            route_paths: list[str] = []
            auth_decs: list[str] = []
            for dec in node.decorator_list:
                rpath = _extract_route_path(dec)
                if rpath is not None:
                    route_paths.append(rpath)
                    continue
                dname = _decorator_name(dec)
                if dname and any(kw in dname.lower() for kw in _AUTH_DECORATOR_KEYWORDS):
                    auth_decs.append(dname)
            for rpath in route_paths:
                items.append(
                    RouteInventoryItem(
                        file_path=rel,
                        function_name=node.name,
                        line_start=node.lineno,
                        route_path=rpath,
                        auth_decorators=auth_decs,
                        has_auth_decorator=bool(auth_decs),
                    )
                )

            if not route_paths and node.name in _HTTP_HANDLER_METHODS:
                http_routes, has_auth_check = _extract_http_server_routes(node)
                for rpath, lineno in http_routes:
                    items.append(
                        RouteInventoryItem(
                            file_path=rel,
                            function_name=node.name,
                            line_start=lineno,
                            route_path=rpath,
                            auth_decorators=["header_auth"] if has_auth_check else [],
                            has_auth_decorator=has_auth_check,
                        )
                    )
    return items
