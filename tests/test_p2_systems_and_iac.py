"""Tests for P2.1 Security Systems Engineer (STRIDE, ADRs, CP-1/CP-3) and IaC Oracle."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.loader import load_agent_specs
from jamie.agents.systems_engineer import ArchitectureDecisionRecord, SecuritySystemsEngineerAgent
from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointId
from jamie.oracles.iac import IaCOracle
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_iac_oracle_detects_dockerfile_k8s_and_terraform_issues(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nRUN echo hi\n", encoding="utf-8")
    (tmp_path / "deploy.yaml").write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: app\n"
        "          securityContext:\n"
        "            privileged: true\n"
        "            runAsNonRoot: false\n",
        encoding="utf-8",
    )
    (tmp_path / "net.tf").write_text('cidr_blocks = ["0.0.0.0/0"]\n', encoding="utf-8")

    res = IaCOracle().scan_directory(tmp_path)
    assert res.passed is False
    rule_ids = {f.rule_id for f in res.findings}
    assert {"IAC-DOCKER-001", "IAC-DOCKER-002", "IAC-K8S-001", "IAC-K8S-002", "IAC-TF-001"} <= rule_ids

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "Dockerfile").write_text("FROM python:3.12-slim\nUSER 1000:1000\n", encoding="utf-8")
    assert IaCOracle().scan_directory(clean_dir).passed is True


def test_security_systems_engineer_stride_adr_cp1_cp3_and_yaml(tmp_path: Path) -> None:
    specs = load_agent_specs(REPO_ROOT / "configs")
    assert "security_systems_engineer" in specs

    bb = Blackboard(tmp_path / "bb.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    cp_mgr = CheckpointManager(bb, mission_id=roe.mission_id)
    sse = SecuritySystemsEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)

    cp1 = sse.request_scope_confirmation(checkpoint_manager=cp_mgr, summary="Confirm lab architecture scope")
    assert cp1.checkpoint_type == CheckpointId.CP_1

    threats = sse.build_stride_model(component="api-gateway", exposed_endpoints=["/api/records/1"])
    assert len(threats) == 4

    adr = ArchitectureDecisionRecord(
        adr_id="ADR-001",
        title="Require mTLS for internal services",
        context="Internal HTTP calls lack peer authentication.",
        decision="Enable mTLS between gateway and backend.",
        consequences=["Requires certificate rotation"],
        breaking_change=True,
    )
    cp3 = sse.propose_adr(adr=adr, checkpoint_manager=cp_mgr, finding_id="f-1")
    assert cp3 is not None
    assert cp3.checkpoint_type == CheckpointId.CP_3

    iac_res = sse.evaluate_iac(REPO_ROOT / "lab" / "app")
    assert iac_res.passed is True
    bb.close()
