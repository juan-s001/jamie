"""Process-boundary adapter delegating SAST scanning to PurpleGuard with builtin AST fallback."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from jamie.agents.ast_sast import StaticFinding, scan_python_ast_sast


class PurpleGuardNotInstalledError(RuntimeError):
    """Raised when the `purpleguard` CLI executable is not available on PATH."""


def _normalize_severity(raw: str) -> str:
    val = raw.strip().lower()
    if val in ("critical", "high", "medium", "low"):
        return val
    if val in ("error", "err"):
        return "high"
    if val in ("warning", "warn"):
        return "medium"
    return "low"


def _parse_purpleguard_json(raw_stdout: str, repo_root: Path) -> list[StaticFinding]:
    """Parse PurpleGuard JSON or SARIF output into Jamie's canonical StaticFinding list."""
    doc = json.loads(raw_stdout)
    findings: list[StaticFinding] = []

    raw_items: list[dict[str, Any]] = []
    if isinstance(doc, dict) and isinstance(doc.get("findings"), list):
        raw_items = [item for item in doc["findings"] if isinstance(item, dict)]
    elif isinstance(doc, list):
        raw_items = [item for item in doc if isinstance(item, dict)]

    for item in raw_items:
        file_raw = str(item.get("file") or item.get("file_path") or item.get("path") or "unknown.py")
        try:
            rel = Path(file_raw).resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            rel = file_raw.replace("\\", "/")
        cwe = str(item.get("cwe") or item.get("rule_id") or "CWE-000")
        rule_id = str(item.get("rule_id") or item.get("sink_symbol") or cwe)
        line = int(item.get("line") or item.get("line_number") or 1)
        sev = _normalize_severity(str(item.get("severity") or "medium"))
        title = str(item.get("title") or item.get("message") or f"PurpleGuard finding {rule_id}")
        summary = str(item.get("message") or item.get("summary") or title)
        findings.append(
            StaticFinding(
                file_path=rel,
                sink_symbol=rule_id,
                line_number=max(1, line),
                cwe=cwe,
                severity=sev,
                title=title,
                summary=summary,
            )
        )
    return findings


class PurpleGuardAdapter:
    """Thin subprocess adapter invoking `purpleguard scan --format json` (zero shared Python imports)."""

    def __init__(self, *, executable: str = "purpleguard", timeout_s: int = 120) -> None:
        self._executable = executable
        self._timeout_s = timeout_s

    def is_available(self) -> bool:
        return shutil.which(self._executable) is not None

    def scan(self, repo_root: Path) -> list[StaticFinding]:
        if not self.is_available():
            raise PurpleGuardNotInstalledError(
                f"PurpleGuard executable {self._executable!r} not found on PATH"
            )
        proc = subprocess.run(
            [self._executable, "scan", str(repo_root), "--format", "json"],
            capture_output=True,
            text=True,
            timeout=self._timeout_s,
            check=False,
        )
        if not proc.stdout.strip():
            raise RuntimeError(
                f"PurpleGuard returned empty output (exit={proc.returncode}): {proc.stderr.strip()}"
            )
        return _parse_purpleguard_json(proc.stdout, repo_root)

    def scan_with_fallback(self, repo_root: Path) -> tuple[list[StaticFinding], str]:
        """Run PurpleGuard when available; fall back cleanly to Jamie's builtin stdlib AST SAST."""
        try:
            return self.scan(repo_root), "purpleguard"
        except (PurpleGuardNotInstalledError, RuntimeError, json.JSONDecodeError, OSError):
            return scan_python_ast_sast(repo_root), "builtin"
