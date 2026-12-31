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
_AUTH_HEADER_TOKENS: frozenset[str] = frozenset(
    {"authorization", "x-api-key", "x-agent-key", "x-admin-key", "bearer"}
)
_AUTH_HELPER_PREFIXES: tuple[str, ...] = ("_auth", "_admin_ok", "_require_", "_check_auth", "_verify_")


def _is_auth_token_string(val: str) -> bool:
    low = val.lower()
    if low in _AUTH_HEADER_TOKENS:
        return True
    return low.startswith("x-") and (low.endswith("-key") or low.endswith("-token"))


def _node_has_auth_logic(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and _is_auth_token_string(sub.value):
            return True
        if isinstance(sub, ast.Attribute) and sub.attr == "compare_digest":
            return True
    return False


def _class_auth_helpers(cls_node: ast.ClassDef | None) -> set[str]:
    if cls_node is None:
        return set()
    helpers: set[str] = set()
    for item in cls_node.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name not in _HTTP_HANDLER_METHODS:
            if any(item.name.startswith(p) for p in _AUTH_HELPER_PREFIXES) or _node_has_auth_logic(item):
                helpers.add(item.name)
    return helpers


def _is_route_literal(val: object) -> bool:
    return isinstance(val, str) and val.startswith("/") and " " not in val and len(val) <= 128


def _is_rpc_method_compare(sub: ast.Compare) -> str | None:
    if not isinstance(sub.left, ast.Name) or sub.left.id != "method":
        return None
    for comp in sub.comparators:
        if isinstance(comp, ast.Constant) and isinstance(comp.value, str) and "/" in comp.value:
            return comp.value
    return None


def _extract_http_server_routes(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    auth_helpers: set[str] | None = None,
) -> tuple[list[tuple[str, int]], bool]:
    """Detect absolute path branches in stdlib http.server handlers and check auth logic."""
    routes: list[tuple[str, int]] = []
    helper_names = auth_helpers or set()
    has_auth_check = _node_has_auth_logic(fn_node)
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Compare):
            for comp in sub.comparators:
                if _is_route_literal(getattr(comp, "value", None)) and isinstance(comp, ast.Constant):
                    routes.append((str(comp.value), getattr(sub, "lineno", fn_node.lineno)))
        elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
            if sub.func.attr == "startswith" and sub.args and isinstance(sub.args[0], ast.Constant):
                if _is_route_literal(sub.args[0].value):
                    routes.append((str(sub.args[0].value), getattr(sub, "lineno", fn_node.lineno)))
            elif sub.func.attr in helper_names:
                has_auth_check = True
    return routes, has_auth_check


def _extract_rpc_routes(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[tuple[str, int]]:
    """Detect JSON-RPC/MCP `if method == 'namespace/action'` dispatch entries."""
    routes: list[tuple[str, int]] = []
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Compare):
            method_name = _is_rpc_method_compare(sub)
            if method_name is not None:
                routes.append((f"rpc:{method_name}", getattr(sub, "lineno", fn_node.lineno)))
    return routes


def _extract_decorator_routes(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[list[str], list[str]]:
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
    return route_paths, auth_decs


def _build_parent_class_map(tree: ast.Module) -> dict[ast.AST, ast.ClassDef]:
    parent_map: dict[ast.AST, ast.ClassDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for child in node.body:
                parent_map[child] = node
    return parent_map


def _collect_file_routes(rel: str, tree: ast.Module) -> list[RouteInventoryItem]:
    items: list[RouteInventoryItem] = []
    parent_classes = _build_parent_class_map(tree)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        route_paths, auth_decs = _extract_decorator_routes(node)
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
        if route_paths:
            continue
        if node.name in _HTTP_HANDLER_METHODS:
            helpers = _class_auth_helpers(parent_classes.get(node))
            http_routes, has_auth_check = _extract_http_server_routes(node, auth_helpers=helpers)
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
        for rpath, lineno in _extract_rpc_routes(node):
            has_auth = _node_has_auth_logic(node)
            items.append(
                RouteInventoryItem(
                    file_path=rel,
                    function_name=node.name,
                    line_start=lineno,
                    route_path=rpath,
                    auth_decorators=["rpc_auth"] if has_auth else [],
                    has_auth_decorator=has_auth,
                )
            )
    return items


def discover_python_routes(repo_root: Path) -> list[RouteInventoryItem]:
    """Walk Python files under `repo_root` and inventory decorator, http.server, and RPC routes + auth checks."""
    items: list[RouteInventoryItem] = []
    for py_file in sorted(repo_root.rglob("*.py")):
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        rel = py_file.relative_to(repo_root).as_posix()
        items.extend(_collect_file_routes(rel, tree))
    return items
