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


def discover_python_routes(repo_root: Path) -> list[RouteInventoryItem]:
    """Walk Python files under `repo_root` and inventory decorated HTTP routes and auth decorators."""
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
    return items
