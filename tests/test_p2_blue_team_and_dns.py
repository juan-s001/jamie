"""Tests for P2.3 Blue Team Agent, Detection-as-Code Oracle, and stdlib UDP DNS canary."""

from __future__ import annotations

import socket
import threading
from pathlib import Path

from jamie.agents.blue_team import BlueTeamAgent
from jamie.agents.loader import load_agent_specs
from jamie.core.blackboard import Blackboard
from jamie.oracles.detection import DetectionRule, TelemetryEvent
from jamie.oracles.dns_canary import build_dns_query_packet, make_dns_canary_server
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_blue_team_detection_as_code_oracle(tmp_path: Path) -> None:
    specs = load_agent_specs(REPO_ROOT / "configs")
    assert "blue_team" in specs

    bb = Blackboard(tmp_path / "bb.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    blue = BlueTeamAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)

    corpus = [
        TelemetryEvent(
            event_id="e1",
            source="http_gateway",
            fields={"status": "403", "path": "/api/records/1", "reason": "cross_tenant_denied"},
            expected_alert=True,
        ),
        TelemetryEvent(
            event_id="e2",
            source="http_gateway",
            fields={"status": "200", "path": "/api/records/1", "reason": "owner_ok"},
            expected_alert=False,
        ),
        TelemetryEvent(
            event_id="e3",
            source="http_gateway",
            fields={"status": "200", "path": "/health", "reason": "ok"},
            expected_alert=False,
        ),
    ]

    good_rule = DetectionRule(
        rule_id="DET-AUTHZ-001",
        title="Cross-tenant record access attempt",
        match_fields={"status": "403", "reason": "cross_tenant_denied"},
    )
    res_good = blue.validate_detection_rule(rule=good_rule, corpus=corpus, finding_id="f-1")
    assert res_good.passed is True
    assert res_good.true_positives == 1
    assert res_good.false_positives == 0

    noisy_rule = DetectionRule(
        rule_id="DET-NOISY-001",
        title="Matches all /api/records traffic",
        match_fields={"path": "/api/records/1"},
    )
    res_noisy = blue.validate_detection_rule(rule=noisy_rule, corpus=corpus, finding_id="f-1")
    assert res_noisy.passed is False
    assert res_noisy.false_positives == 1
    bb.close()


def test_stdlib_udp_dns_canary_listener() -> None:
    server, state = make_dns_canary_server("127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert state.has_token("tok999") is False
        packet = build_dns_query_packet("tok999.canary.local")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3.0)
            sock.sendto(packet, ("127.0.0.1", port))
            resp, _ = sock.recvfrom(512)
            assert resp[:2] == packet[:2]
        assert state.has_token("tok999") is True
    finally:
        server.shutdown()
        server.server_close()
