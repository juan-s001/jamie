"""Phase 2 full-phase end-to-end integration test across all 10 core agents + opt-in supply chain."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.blue_team import BlueTeamAgent
from jamie.agents.phase1 import AdvisoryManagerAgent, AdvisoryReviewerAgent, SecurityEngineerAgent
from jamie.agents.quality_engineer import QualityEngineerAgent
from jamie.agents.red_team import RedTeamAgent
from jamie.agents.supply_chain import SupplyChainEngineerAgent
from jamie.agents.systems_engineer import SecuritySystemsEngineerAgent
from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointAction
from jamie.oracles.detection import DetectionRule, TelemetryEvent
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_phase2_full_swarm_pipeline_end_to_end(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "p2.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    cp_mgr = CheckpointManager(bb, mission_id=roe.mission_id)

    sample = tmp_path / "app"
    sample.mkdir()
    service_py = sample / "service.py"
    service_py.write_text(
        "@app.route('/api/items')\ndef list_items():\n    return []\n",
        encoding="utf-8",
    )
    (sample / "Dockerfile").write_text("FROM python:3.12-slim\nUSER 1000:1000\n", encoding="utf-8")

    # 1. Systems Engineer: CP-1 scope confirmation, STRIDE, IaC check
    sse = SecuritySystemsEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    cp1 = sse.request_scope_confirmation(checkpoint_manager=cp_mgr, summary="Confirm Phase 2 scope")
    cp_mgr.resolve_checkpoint(checkpoint_id=cp1.checkpoint_id, action=CheckpointAction.APPROVE, actor="human:lead")
    assert len(sse.build_stride_model(component="service", exposed_endpoints=["/api/items"])) == 4
    assert sse.evaluate_iac(sample).passed is True

    # 2. Red Team: Attack-Surface Graph & campaign plan
    rt = RedTeamAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    graph = rt.map_repository_surface(sample)
    plan = rt.plan_campaign(graph)
    assert "/api/items" in plan.prioritized_endpoints

    # 3. Security Engineer: Candidate discovery
    sec = SecurityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    cands = sec.scan_unauthenticated_routes(sample)
    assert len(cands) == 1
    fid = cands[0].finding_id

    # 4. Quality Engineer: AST quality gates
    qe = QualityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    assert qe.run_quality_gates(files=[service_py], finding_id=fid).passed is True

    # 5. Blue Team: Detection-as-Code verification
    bt = BlueTeamAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    rule = DetectionRule(rule_id="DET-P2-1", title="Unauth API hit", match_fields={"status": "401"})
    corpus = [
        TelemetryEvent(event_id="1", source="gw", fields={"status": "401"}, expected_alert=True),
        TelemetryEvent(event_id="2", source="gw", fields={"status": "200"}, expected_alert=False),
    ]
    assert bt.validate_detection_rule(rule=rule, corpus=corpus, finding_id=fid).passed is True

    # 6. Opt-in Supply Chain Engineer + Advisory Reviewer & Manager
    sc = SupplyChainEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    assert sc.audit_workflows(REPO_ROOT) == []

    reviewer = AdvisoryReviewerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    assert reviewer.submit_review(finding_id=fid, concurs=True, comments=["Phase 2 verified"]).advisory_only is True

    manager = AdvisoryManagerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    assert manager.summarize_mission().total_events >= 6

    assert bb.verify_chain() >= 6
    bb.close()
