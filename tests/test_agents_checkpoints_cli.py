"""Tests for Phase 1 agents, declarative YAML loader, AST routes, checkpoints, reporting, and CLI."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from jamie.agents.ast_routes import discover_python_routes
from jamie.agents.loader import load_agent_specs
from jamie.agents.phase1 import (
    AdvisoryManagerAgent,
    AdvisoryReviewerAgent,
    SecurityEngineerAgent,
    SweAgent,
    TestEngineerAgent,
    VerifierAgent,
)
from jamie.checkpoints.manager import CheckpointError, CheckpointManager
from jamie.cli.main import main as cli_main
from jamie.core.artifacts import ArtifactStore
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointAction, CheckpointId
from jamie.oracles.predicates import PredicateVerdict
from jamie.oracles.runner import VerificationOracle
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe
from jamie.reporting.exporter import export_report

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_declarative_agent_loader_core_and_optional() -> None:
    core_only = load_agent_specs(REPO_ROOT / "configs")
    assert {
        "security_engineer",
        "pen_tester",
        "swe_agent",
        "test_engineer",
        "reviewer_engineer",
        "manager",
    } <= set(core_only.keys())
    assert core_only["reviewer_engineer"].advisory_only is True
    assert core_only["manager"].advisory_only is True
    assert "supply_chain_engineer" not in core_only

    with_opt = load_agent_specs(REPO_ROOT / "configs", enabled_optional=["supply_chain_engineer"])
    assert "supply_chain_engineer" in with_opt

    with pytest.raises(ValueError):
        load_agent_specs(REPO_ROOT / "configs", enabled_optional=["nonexistent_agent"])


def test_ast_route_inventory_detects_missing_auth_decorators(tmp_path: Path) -> None:
    app_file = tmp_path / "routes.py"
    app_file.write_text(
        "@app.route('/api/public')\n"
        "def public_handler():\n"
        "    return 'ok'\n\n"
        "@app.route('/api/private')\n"
        "@require_auth\n"
        "def private_handler():\n"
        "    return 'secret'\n",
        encoding="utf-8",
    )
    items = discover_python_routes(tmp_path)
    by_path = {i.route_path: i for i in items}
    assert by_path["/api/public"].has_auth_decorator is False
    assert by_path["/api/private"].has_auth_decorator is True
    assert "require_auth" in by_path["/api/private"].auth_decorators


def test_checkpoint_manager_raise_resolve_and_fail_closed_expiry(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "bb.db")
    mgr = CheckpointManager(bb, mission_id="m-cp")
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

    cp1 = mgr.raise_checkpoint(
        checkpoint_type=CheckpointId.CP_4,
        summary="Approve patch PR #1",
        finding_id="f-1",
        timeout_s=600,
        now_utc=t0,
    )
    assert len(mgr.list_checkpoints(pending_only=True)) == 1

    with pytest.raises(CheckpointError):
        mgr.resolve_checkpoint(
            checkpoint_id=cp1.checkpoint_id,
            action=CheckpointAction.APPROVE,
            actor="agent.reviewer",
        )

    resolved = mgr.resolve_checkpoint(
        checkpoint_id=cp1.checkpoint_id,
        action=CheckpointAction.APPROVE,
        actor="human:juan",
        note="Looks good",
        now_utc=t0 + timedelta(seconds=30),
    )
    assert resolved.status == "RESOLVED"
    assert resolved.action == CheckpointAction.APPROVE

    cp2 = mgr.raise_checkpoint(
        checkpoint_type=CheckpointId.CP_2,
        summary="Confirm intrusive check",
        finding_id="f-2",
        timeout_s=60,
        now_utc=t0,
    )
    expired = mgr.expire_overdue(now_utc=t0 + timedelta(seconds=120))
    assert len(expired) == 1
    assert expired[0].checkpoint_id == cp2.checkpoint_id
    assert expired[0].status == "EXPIRED"
    assert expired[0].action == CheckpointAction.ABORT
    bb.close()


def test_phase1_agents_reporting_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db_path = tmp_path / "mission.db"
    bb = Blackboard(db_path)
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    store = ArtifactStore(tmp_path / "artifacts")

    repo_dir = tmp_path / "sample_repo"
    repo_dir.mkdir()
    (repo_dir / "service.py").write_text(
        "@app.route('/api/items')\ndef list_items():\n    return []\n",
        encoding="utf-8",
    )

    sec = SecurityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    cands = sec.scan_unauthenticated_routes(repo_dir)
    assert len(cands) == 1
    fid = cands[0].finding_id

    v_oracle = VerificationOracle(mission_id=roe.mission_id, blackboard=bb, artifacts=store)
    verifier = VerifierAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy, oracle=v_oracle)
    verdict = verifier.verify_finding(
        finding_id=fid,
        target_url="http://127.0.0.1:8080/api/items",
        verdict=PredicateVerdict(predicate_type="cross_identity_differential", verified=True, detail="ok"),
        raw_evidence="sample evidence",
    )
    assert verdict.verified is True

    swe = SweAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    swe.record_patch_candidate(finding_id=fid, diff_summary="Add @require_auth", touched_files=["service.py"])

    tester = TestEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    tester.record_test_patch(finding_id=fid, test_files=["tests/test_service.py"], summary="Add authz test")

    reviewer = AdvisoryReviewerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    note = reviewer.submit_review(finding_id=fid, concurs=True, comments=["Clean diff"])
    assert note.concurs is True
    assert note.advisory_only is True

    manager = AdvisoryManagerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    brief = manager.summarize_mission()
    assert brief.open_findings == 1

    sarif = json.loads(export_report(bb, mission_id=roe.mission_id, fmt="sarif"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1

    md = export_report(bb, mission_id=roe.mission_id, fmt="markdown")
    assert fid in md
    bb.close()

    # CLI checks: doctor, status, audit verify, report
    rc = cli_main(["doctor", "--models", str(REPO_ROOT / "configs" / "models.example.yaml")])
    assert rc == 0
    doc_out = json.loads(capsys.readouterr().out)
    assert doc_out["python_ok"] is True

    rc = cli_main(["audit", "verify", "--db", str(db_path)])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    rc = cli_main(["status", "--db", str(db_path), "--mission", roe.mission_id])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["event_count"] >= 5

    out_sarif = tmp_path / "out.sarif"
    rc = cli_main(["report", "--db", str(db_path), "--mission", roe.mission_id, "--format", "sarif", "--output", str(out_sarif)])
    assert rc == 0
    assert json.loads(out_sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"
