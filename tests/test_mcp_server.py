"""Commit 5 (v0.2.0) tests: Pure-stdlib inbound MCP JSON-RPC 2.0 stdio server (`jamie mcp`)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from jamie.runtime.runner import run_demo


def _send_mcp_lines(requests: list[str]) -> list[dict]:
    proc = subprocess.Popen(
        [sys.executable, "-m", "jamie.cli.main", "mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    payload = "\n".join(requests) + "\n"
    stdout, stderr = proc.communicate(payload, timeout=30)
    assert proc.returncode == 0, f"MCP server exited {proc.returncode}: {stderr}"
    return [json.loads(line) for line in stdout.splitlines() if line.strip()]


def test_mcp_stdio_initialize_tools_list_and_scan(tmp_path: Path) -> None:
    vuln_dir = tmp_path / "app"
    vuln_dir.mkdir()
    (vuln_dir / "vuln.py").write_text(
        "def q(cur, uid):\n    return cur.execute(f'SELECT * FROM t WHERE id = {uid}')\n",
        encoding="utf-8",
    )

    responses = _send_mcp_lines(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "jamie_scan", "arguments": {"target": str(vuln_dir), "fail_on": "high"}},
                }
            ),
        ]
    )

    # Notification produces no response -> exactly 3 responses
    assert [r["id"] for r in responses] == [1, 2, 3]
    assert responses[0]["result"]["serverInfo"]["name"] == "jamie-swarm"

    tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
    assert {"jamie_scan", "jamie_run_lab", "jamie_status", "jamie_audit_verify", "jamie_report"}.issubset(tool_names)

    scan_res = responses[2]["result"]
    assert scan_res["isError"] is False
    scan_data = json.loads(scan_res["content"][0]["text"])
    assert scan_data["gate_passed"] is False
    assert scan_data["by_severity"]["high"] >= 1


def test_mcp_stdio_audit_verify_status_report_and_fail_closed_errors(tmp_path: Path) -> None:
    demo = run_demo(output_dir=tmp_path / "demo")
    db_path = str(demo["db_path"])
    mission_id = str(demo["mission_id"])

    responses = _send_mcp_lines(
        [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "jamie_status", "arguments": {"db": db_path, "mission": mission_id}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "jamie_audit_verify", "arguments": {"db": db_path}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "jamie_report",
                        "arguments": {"db": db_path, "mission": mission_id, "format": "sarif"},
                    },
                }
            ),
            # Fail-closed error cases: missing DB, unknown method, invalid JSON
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "tools/call",
                    "params": {"name": "jamie_audit_verify", "arguments": {"db": str(tmp_path / "missing.db")}},
                }
            ),
            json.dumps({"jsonrpc": "2.0", "id": 14, "method": "nonexistent/method"}),
            "{not-valid-json",
        ]
    )

    assert len(responses) == 6
    status_data = json.loads(responses[0]["result"]["content"][0]["text"])
    assert status_data["audit_chain_valid"] is True
    assert status_data["event_count"] > 0

    audit_data = json.loads(responses[1]["result"]["content"][0]["text"])
    assert audit_data["valid"] is True

    rep_data = json.loads(responses[2]["result"]["content"][0]["text"])
    assert json.loads(rep_data["content"])["version"] == "2.1.0"

    # Missing DB returns isError=True fail-closed
    assert responses[3]["result"]["isError"] is True
    # Unknown method -> -32601
    assert responses[4]["error"]["code"] == -32601
    # Invalid JSON -> -32700
    assert responses[5]["error"]["code"] == -32700
