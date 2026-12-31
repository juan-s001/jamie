"""Tests for P2.5 Supply Chain Engineer, ARTEXAdapter, Egress Guard, MCP bridge, and CI workflow."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from jamie.agents.supply_chain import SupplyChainEngineerAgent
from jamie.core.blackboard import Blackboard
from jamie.integrations.artex import ARTEXAdapter, ArtexConfig
from jamie.integrations.mcp import McpJsonRpcBridge
from jamie.policy.egress import EgressBlockedError, is_blocked_ip, normalize_hostname, validate_egress_target
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_egress_guard_blocks_private_6to4_mapped_and_unlisted_hosts() -> None:
    assert normalize_hostname("EXAMPLE.COM.") == "example.com"
    assert is_blocked_ip("169.254.169.254") is True
    assert is_blocked_ip("2002:c0a8:0101::1") is True
    assert is_blocked_ip("::ffff:127.0.0.1", allow_loopback=False) is True
    assert is_blocked_ip("93.184.216.34") is False

    fake_public = lambda h, p, **kw: [(0, 0, 0, "", ("93.184.216.34", p))]
    fake_private = lambda h, p, **kw: [(0, 0, 0, "", ("10.0.0.5", p))]

    host, ips = validate_egress_target(
        "https://api.example.com/v1",
        allowed_hosts=frozenset({"api.example.com"}),
        resolver=fake_public,
    )
    assert host == "api.example.com"
    assert ips == ["93.184.216.34"]

    with pytest.raises(EgressBlockedError):
        validate_egress_target(
            "https://api.example.com/v1",
            allowed_hosts=frozenset({"api.example.com"}),
            resolver=fake_private,
        )


def test_supply_chain_engineer_sbom_and_workflow_sha_audit(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "bb.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    sc = SupplyChainEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)

    sbom = sc.generate_sbom(REPO_ROOT / "pyproject.toml")
    assert sbom.project_name == "jamie-swarm"
    assert len(sbom.dependencies) == 2

    # Repo's own CI workflow must be SHA-pinned with 0 findings
    assert sc.audit_workflows(REPO_ROOT) == []

    # Unpinned workflow triggers SC-GHA-001
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "bad.yml").write_text("steps:\n  - uses: actions/checkout@v4\n", encoding="utf-8")
    findings = sc.audit_workflows(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "SC-GHA-001"
    bb.close()


def test_artex_external_http_adapter_and_mcp_bridge(tmp_path: Path) -> None:
    class _FakeArtex(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps(
                {
                    "findings": [
                        {
                            "id": "ext-1",
                            "cwe": "CWE-862",
                            "title": "External finding",
                            "file_path": "app/routes.py",
                            "symbol": "handler",
                            "line_number": 12,
                            "severity": "high",
                        }
                    ]
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeArtex)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        adapter = ARTEXAdapter(ArtexConfig(base_url=f"http://127.0.0.1:{port}"))
        cands = adapter.fetch_candidates(asset_id="demo")
        assert len(cands) == 1
        assert cands[0].source_tool == "artex_external"
    finally:
        server.shutdown()
        server.server_close()

    bb = Blackboard(tmp_path / "bb.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    bridge = McpJsonRpcBridge(policy)
    bridge.register_tool(name="blackboard.read", description="Read events", handler=lambda args: {"ok": True})
    bridge.register_tool(name="worktree.apply_patch", description="Apply patch", handler=lambda args: {"patched": True})

    listed = bridge.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, agent_role="manager")
    assert len(listed["result"]["tools"]) == 2

    ok = bridge.handle_request(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "blackboard.read", "arguments": {}}},
        agent_role="manager",
    )
    assert ok["result"] == {"ok": True}

    denied = bridge.handle_request(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "worktree.apply_patch", "arguments": {}}},
        agent_role="manager",
    )
    assert denied["error"]["code"] == -32003
    bb.close()
