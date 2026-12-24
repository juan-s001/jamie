"""Tests for P3.3 optional forensics/compliance plugins, enterprise adapters, and gVisor/Kata runtime."""

from __future__ import annotations

from pathlib import Path

import pytest

from jamie.agents.loader import load_agent_specs
from jamie.agents.optional_plugins import ComplianceAnalystAgent, ForensicsAnalystAgent
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import Candidate, EventType
from jamie.integrations.enterprise import (
    InMemoryEdrAdapter,
    InMemorySiemAdapter,
    InMemoryTicketingAdapter,
    SiemAlert,
)
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe
from jamie.sandbox.broker import SandboxError, build_docker_run_args

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_optional_forensics_and_compliance_plugins(tmp_path: Path) -> None:
    specs = load_agent_specs(
        REPO_ROOT / "configs",
        enabled_optional=["forensics_analyst", "compliance_analyst"],
    )
    assert specs["forensics_analyst"].advisory_only is True
    assert specs["compliance_analyst"].advisory_only is True

    bb = Blackboard(tmp_path / "p3.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)

    cand = Candidate(
        finding_id="f-comp-1",
        asset_id="app",
        sink_symbol="get_rec",
        file_path="api.py",
        cwe="CWE-862",
        title="Missing authz check",
        source_tool="ast_routes",
    )
    bb.append_event(
        mission_id=roe.mission_id,
        actor="security_engineer",
        event_type=EventType.CANDIDATE_CREATED,
        payload=cand.model_dump(mode="json"),
        finding_id=cand.finding_id,
    )

    forensics = ForensicsAnalystAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    tl = forensics.reconstruct_timeline()
    assert tl.chain_verified_events == 1
    assert len(tl.entries) == 1

    compliance = ComplianceAnalystAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    mappings = compliance.map_mission_controls()
    assert len(mappings) == 1
    assert "OWASP-A01:2021" in mappings[0].controls
    assert "SOC2-CC6.1" in mappings[0].controls
    bb.close()


def test_enterprise_adapters_and_gvisor_kata_runtime() -> None:
    siem = InMemorySiemAdapter()
    aid = siem.emit_alert(SiemAlert(alert_id="a-1", source="jamie", severity="high", summary="Verified finding"))
    assert aid == "a-1"

    edr = InMemoryEdrAdapter()
    cid = edr.apply_containment(host_id="host-42", action="isolate_container")
    assert edr.revert_containment(containment_id=cid) is True

    tickets = InMemoryTicketingAdapter()
    tkt = tickets.create_ticket(title="Fix CWE-862", finding_id="f-1")
    assert tkt.ticket_id == "TKT-0001"

    runsc_args = build_docker_run_args(image="python:3.12-slim", command=["true"], runtime="runsc")
    assert "--runtime" in runsc_args and runsc_args[runsc_args.index("--runtime") + 1] == "runsc"

    kata_args = build_docker_run_args(image="python:3.12-slim", command=["true"], runtime="kata-runtime")
    assert "--runtime" in kata_args and kata_args[kata_args.index("--runtime") + 1] == "kata-runtime"

    with pytest.raises(SandboxError):
        build_docker_run_args(image="python:3.12-slim", command=["true"], runtime="unsafe-runtime")
