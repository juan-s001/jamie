"""Pure-stdlib MCP JSON-RPC 2.0 stdio server exposing Jamie tools to Claude Code, Cursor, and IDE agents.

Preserves Jamie's strict 2-dependency runtime cap (zero external MCP SDK required).
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any, TextIO

from jamie.core.blackboard import Blackboard, ChainTamperError
from jamie.reporting.exporter import export_report
from jamie.runtime.runner import run_scan

PROTOCOL_VERSION = "2024-11-05"


def _package_version() -> str:
    try:
        return importlib.metadata.version("jamie-swarm")
    except importlib.metadata.PackageNotFoundError:
        return "0.2.0"


TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "jamie_scan",
        "description": "Zero-config DevSecOps scan (AST SAST + route/authz + IaC) with severity gate and SARIF.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Path to repository or file to scan (default: '.')"},
                "sast_backend": {"type": "string", "enum": ["builtin", "purpleguard"], "default": "builtin"},
                "fail_on": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "none"],
                    "default": "high",
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "jamie_run_lab",
        "description": "Execute Jamie's reproducible closed-loop lab proof (3 non-LLM predicates, real git diff, independent pytest, replay, signed CP-4).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "runs": {"type": "integer", "minimum": 1, "maximum": 5, "default": 1},
            },
        },
    },
    {
        "name": "jamie_status",
        "description": "Return mission event count and SHA-256 audit chain integrity status for a Blackboard DB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string", "description": "Path to Blackboard SQLite DB"},
                "mission": {"type": "string", "description": "Mission ID"},
            },
            "required": ["db", "mission"],
        },
    },
    {
        "name": "jamie_audit_verify",
        "description": "Verify Blackboard SHA-256 hash chain and optional oracle HMAC writer authentication.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string", "description": "Path to Blackboard SQLite DB"},
                "hmac_key_env": {"type": "string", "description": "Optional env var holding mission HMAC key"},
            },
            "required": ["db"],
        },
    },
    {
        "name": "jamie_report",
        "description": "Export a Jamie mission report in markdown, json, or sarif (2.1.0) format.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string", "description": "Path to Blackboard SQLite DB"},
                "mission": {"type": "string", "description": "Mission ID"},
                "format": {"type": "string", "enum": ["markdown", "json", "sarif"], "default": "json"},
            },
            "required": ["db", "mission"],
        },
    },
]


def _tool_scan(arguments: dict[str, Any]) -> dict[str, Any]:
    target = str(arguments.get("target") or ".")
    sast_backend = str(arguments.get("sast_backend") or "builtin")
    fail_on = str(arguments.get("fail_on") or "high")
    res = run_scan(Path(target), sast_backend=sast_backend, fail_on=fail_on)
    return {k: v for k, v in res.items() if k != "sarif"}


def _tool_run_lab(arguments: dict[str, Any]) -> dict[str, Any]:
    runs = max(1, min(5, int(arguments.get("runs") or 1)))
    repo_root = Path(__file__).resolve().parents[3]
    proof_script = repo_root / "benchmarks" / "run_lab_closed_loop.py"
    if not proof_script.is_file():
        raise FileNotFoundError(f"Lab proof script not found: {proof_script}")
    spec = importlib.util.spec_from_file_location("jamie_mcp_lab_proof", proof_script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return dict(mod.run_lab_proof(runs=runs))


def _tool_status(arguments: dict[str, Any]) -> dict[str, Any]:
    db_path = Path(str(arguments["db"]))
    mission_id = str(arguments["mission"])
    if not db_path.is_file():
        raise FileNotFoundError(f"Blackboard DB not found: {db_path}")
    bb = Blackboard(db_path)
    try:
        events = bb.list_events(mission_id=mission_id)
        try:
            bb.verify_chain()
            valid, err = True, None
        except ChainTamperError as exc:
            valid, err = False, str(exc)
        return {
            "mission_id": mission_id,
            "event_count": len(events),
            "audit_chain_valid": valid,
            "audit_chain_error": err,
        }
    finally:
        bb.close()


def _tool_audit_verify(arguments: dict[str, Any]) -> dict[str, Any]:
    db_path = Path(str(arguments["db"]))
    if not db_path.is_file():
        raise FileNotFoundError(f"Blackboard DB not found: {db_path}")
    hmac_env = arguments.get("hmac_key_env")
    hmac_key = os.environ.get(str(hmac_env)) if hmac_env else None
    bb = Blackboard(db_path)
    try:
        try:
            count = bb.verify_chain(hmac_key=hmac_key)
            return {"valid": True, "events_verified": count, "oracle_mac_verified": bool(hmac_key), "error": None}
        except ChainTamperError as exc:
            return {"valid": False, "events_verified": 0, "oracle_mac_verified": bool(hmac_key), "error": str(exc)}
    finally:
        bb.close()


def _tool_report(arguments: dict[str, Any]) -> dict[str, Any]:
    db_path = Path(str(arguments["db"]))
    mission_id = str(arguments["mission"])
    fmt = str(arguments.get("format") or "json")
    if fmt not in ("markdown", "json", "sarif"):
        raise ValueError(f"Unsupported report format: {fmt!r}")
    if not db_path.is_file():
        raise FileNotFoundError(f"Blackboard DB not found: {db_path}")
    bb = Blackboard(db_path)
    try:
        rendered = export_report(bb, mission_id=mission_id, fmt=fmt)
        return {"mission_id": mission_id, "format": fmt, "content": rendered}
    finally:
        bb.close()


_TOOL_DISPATCH = {
    "jamie_scan": _tool_scan,
    "jamie_run_lab": _tool_run_lab,
    "jamie_status": _tool_status,
    "jamie_audit_verify": _tool_audit_verify,
    "jamie_report": _tool_report,
}


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    handler = _TOOL_DISPATCH.get(name)
    if handler is None:
        raise KeyError(f"Unknown MCP tool: {name!r}")
    return handler(arguments)


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request dict and return the response dict (or None for notifications)."""
    req_id = req.get("id")
    method = req.get("method")
    raw_params = req.get("params")
    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

    # Notifications (no id) must not receive a response
    if req_id is None and isinstance(method, str) and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "jamie-swarm", "version": _package_version()},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        raw_args = params.get("arguments")
        arguments: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}
        try:
            data = _call_tool(tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {"type": "text", "text": json.dumps({"error": str(exc), "type": type(exc).__name__})}
                    ],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method!r}"},
    }


def run_stdio_server(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    """Run the newline-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out_stream.write(json.dumps(err_resp) + "\n")
            out_stream.flush()
            continue

        if not isinstance(req, dict):
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
            }
            out_stream.write(json.dumps(err_resp) + "\n")
            out_stream.flush()
            continue

        resp = handle_request(req)
        if resp is not None:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()
    return 0
