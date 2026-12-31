"""Pluggable, general-purpose Python AST security rules for Jamie.

Each rule inspects a parsed module AST and returns `StaticFinding` objects.
Rules stay small and focused (low cyclomatic complexity) so Jamie passes its
own quality gate and new rules can be registered cleanly without editing the
core scanner loop.
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from typing import Any

RuleFunc = Callable[[str, ast.Module, type[Any]], list[Any]]
RULE_REGISTRY: list[tuple[str, RuleFunc]] = []

_UNCHECKED_SYSCALL_ATTRS: frozenset[str] = frozenset({"syscall", "prctl", "setuid", "setgid"})
_UNCHECKED_HELPER_SUFFIXES: tuple[str, ...] = ("_seccomp", "_landlock", "_sandbox")
_SECURITY_FN_KEYWORDS: tuple[str, ...] = (
    "auth",
    "verify",
    "sandbox",
    "policy",
    "policies",
    "audit",
    "approve",
    "approval",
    "save_",
    "load_",
    "validate",
    "seccomp",
    "landlock",
)
_SENSITIVE_FILE_KEYWORDS: tuple[str, ...] = (
    "policy",
    "policies",
    "secret",
    "token",
    "approval",
    "approvals",
    "audit",
)
_SECRET_COMPARE_KEYWORDS: tuple[str, ...] = (
    "agent_key",
    "admin_key",
    "api_key",
    "secret",
    "signature",
)


def register_rule(rule_id: str) -> Callable[[RuleFunc], RuleFunc]:
    """Decorator registering an AST rule function in `RULE_REGISTRY`."""

    def _decorator(fn: RuleFunc) -> RuleFunc:
        RULE_REGISTRY.append((rule_id, fn))
        return fn

    return _decorator


def _iter_functions(tree: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _call_label(call: ast.Call) -> str:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return ""


def _is_unchecked_security_call(call: ast.Call) -> bool:
    name = _call_label(call)
    if not name:
        return False
    if name in _UNCHECKED_SYSCALL_ATTRS:
        return True
    return any(name.endswith(sfx) for sfx in _UNCHECKED_HELPER_SUFFIXES)


def _is_silent_handler(handler: ast.ExceptHandler) -> bool:
    if len(handler.body) != 1:
        return False
    stmt = handler.body[0]
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Return):
        val = stmt.value
        return val is None or (isinstance(val, ast.Constant) and val.value is None)
    return False


def _expr_contains_keyword(expr: ast.expr, keywords: tuple[str, ...]) -> str | None:
    text = ast.unparse(expr).lower() if hasattr(ast, "unparse") else ""
    for kw in keywords:
        if kw in text:
            return kw
    return None


def _scope_mentions_attr(scope: ast.AST, attr_name: str) -> bool:
    return any(isinstance(n, ast.Attribute) and n.attr == attr_name for n in ast.walk(scope))


def _scope_mentions_chmod_0600(scope: ast.AST) -> bool:
    for node in ast.walk(scope):
        if isinstance(node, ast.Attribute) and node.attr == "chmod":
            return True
        if isinstance(node, ast.Constant) and node.value == 0o600:
            return True
    return False


def _is_write_open_call(node: ast.Call) -> bool:
    if not (isinstance(node.func, ast.Name) and node.func.id == "open"):
        return False
    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
        return any(m in node.args[1].value for m in ("w", "a", "+"))
    return False


@register_rule("SAST-UNCHECKED-SEC-CALL")
def rule_unchecked_security_calls(rel: str, tree: ast.Module, finding_cls: type[Any]) -> list[Any]:
    """CWE-252: Detect security-critical syscalls or sandbox installers whose return value is ignored."""
    findings: list[Any] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            if _is_unchecked_security_call(node.value):
                label = _call_label(node.value)
                lineno = getattr(node, "lineno", 1)
                findings.append(
                    finding_cls(
                        file_path=rel,
                        sink_symbol=label,
                        line_number=lineno,
                        cwe="CWE-252",
                        severity="high",
                        title=f"Unchecked return value from security call `{label}()`",
                        summary=(
                            f"Call to `{label}()` at {rel}:{lineno} discards its return value; "
                            "security-enforcement failures may be silently ignored."
                        ),
                    )
                )
    return findings


@register_rule("SAST-SILENT-EXCEPT-SEC")
def rule_silent_except_in_security_fn(rel: str, tree: ast.Module, finding_cls: type[Any]) -> list[Any]:
    """CWE-755: Flag silent exception swallowing inside security/auth/persistence functions."""
    findings: list[Any] = []
    for fn in _iter_functions(tree):
        fn_low = fn.name.lower()
        if not any(kw in fn_low for kw in _SECURITY_FN_KEYWORDS):
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.ExceptHandler) and _is_silent_handler(node):
                lineno = getattr(node, "lineno", fn.lineno)
                findings.append(
                    finding_cls(
                        file_path=rel,
                        sink_symbol=f"{fn.name}:except",
                        line_number=lineno,
                        cwe="CWE-755",
                        severity="low",
                        title=f"Silent exception handling in security/state function `{fn.name}`",
                        summary=(
                            f"Exception handler at {rel}:{lineno} silently swallows errors inside "
                            f"`{fn.name}()`, risking fail-open or hidden corruption."
                        ),
                    )
                )
    return findings


@register_rule("SAST-B64-ISPRINTABLE")
def rule_b64_isprintable_bypass(rel: str, tree: ast.Module, finding_cls: type[Any]) -> list[Any]:
    """CWE-176: Detect base64 decode filtered by `.isprintable()` (skips valid payloads with newlines/tabs)."""
    findings: list[Any] = []
    for fn in _iter_functions(tree):
        has_b64 = _scope_mentions_attr(fn, "b64decode")
        has_print = _scope_mentions_attr(fn, "isprintable")
        if has_b64 and has_print:
            findings.append(
                finding_cls(
                    file_path=rel,
                    sink_symbol=f"{fn.name}:b64decode",
                    line_number=fn.lineno,
                    cwe="CWE-176",
                    severity="medium",
                    title=f"Base64 scan/decode in `{fn.name}` uses `.isprintable()`",
                    summary=(
                        f"Function `{fn.name}()` at {rel}:{fn.lineno} pairs `b64decode()` with "
                        "`.isprintable()`, which rejects payloads containing `\\n`/`\\r`/`\\t`."
                    ),
                )
            )
    return findings


@register_rule("SAST-SENSITIVE-FILE-WRITE")
def rule_insecure_sensitive_file_write(rel: str, tree: ast.Module, finding_cls: type[Any]) -> list[Any]:
    """CWE-732: Flag sensitive state/policy/audit file writes without explicit 0600 permissions."""
    findings: list[Any] = []
    for fn in _iter_functions(tree):
        if _scope_mentions_chmod_0600(fn):
            continue
        for node in ast.walk(fn):
            if not isinstance(node, ast.Call):
                continue
            target_expr: ast.expr | None = None
            sink = ""
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("write_text", "write_bytes"):
                target_expr = node.func.value
                sink = node.func.attr
            elif _is_write_open_call(node):
                target_expr = node.args[0]
                sink = "open(write)"
            if target_expr is None:
                continue
            kw = _expr_contains_keyword(target_expr, _SENSITIVE_FILE_KEYWORDS)
            if kw is not None:
                lineno = getattr(node, "lineno", fn.lineno)
                findings.append(
                    finding_cls(
                        file_path=rel,
                        sink_symbol=f"{fn.name}:{sink}",
                        line_number=lineno,
                        cwe="CWE-732",
                        severity="medium",
                        title=f"Sensitive `{kw}` file write without explicit 0600 mode",
                        summary=(
                            f"`{sink}` at {rel}:{lineno} writes a `{kw}` file without "
                            "explicit `chmod(0o600)` permission restriction."
                        ),
                    )
                )
    return findings


@register_rule("SAST-NON-CT-SECRET-LOOKUP")
def rule_non_constant_time_secret_lookup(rel: str, tree: ast.Module, finding_cls: type[Any]) -> list[Any]:
    """CWE-208: Flag direct equality comparisons on secret-named variables without `compare_digest`."""
    findings: list[Any] = []
    for fn in _iter_functions(tree):
        if _scope_mentions_attr(fn, "compare_digest"):
            continue
        for node in ast.walk(fn):
            if not isinstance(node, ast.Compare):
                continue
            if not any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
                continue
            kw = _expr_contains_keyword(node.left, _SECRET_COMPARE_KEYWORDS)
            if kw is not None and not isinstance(node.comparators[0], ast.Constant):
                lineno = getattr(node, "lineno", fn.lineno)
                findings.append(
                    finding_cls(
                        file_path=rel,
                        sink_symbol=f"{fn.name}:eq",
                        line_number=lineno,
                        cwe="CWE-208",
                        severity="low",
                        title=f"Non-constant-time comparison on `{kw}`",
                        summary=(
                            f"Direct equality check on `{kw}` at {rel}:{lineno} does not use "
                            "`hmac.compare_digest()`."
                        ),
                    )
                )
    return findings


def run_registered_rules(rel: str, tree: ast.Module, finding_cls: type[Any]) -> list[Any]:
    """Execute all registered pluggable AST security rules against a parsed module."""
    results: list[Any] = []
    for _rule_id, rule_fn in RULE_REGISTRY:
        results.extend(rule_fn(rel, tree, finding_cls))
    return results
