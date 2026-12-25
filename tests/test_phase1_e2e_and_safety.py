"""Phase 1 end-to-end closed-loop and safety acceptance test suite."""

from __future__ import annotations

import json
import sqlite3
import tomllib
from pathlib import Path

import pytest

from jamie.agents.phase1 import (
    AdvisoryManagerAgent,
    AdvisoryReviewerAgent,
    SecurityEngineerAgent,
    SweAgent,
    TestEngineerAgent,
    VerifierAgent,
)
from jamie.checkpoints.manager import CheckpointError, CheckpointManager
from jamie.core.artifacts import ArtifactStore
from jamie.core.blackboard import Blackboard, ChainTamperError
from jamie.core.schemas import CheckpointAction, CheckpointId, EventType, FindingState
from jamie.core.state_machine import DeterministicOrchestrator
from jamie.core.worktree import validate_patch_candidate_paths
from jamie.models.redactor import Redactor, SecretsVault
from jamie.oracles.predicates import evaluate_cross_identity_differential
from jamie.oracles.runner import ReplayOracle, VerificationOracle
from jamie.policy.gateway import PolicyEngine, PolicyViolationError
from jamie.policy.roe import load_roe, sign_roe_hmac, verify_roe_authorization
from jamie.reporting.exporter import export_report

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_phase1_closed_loop_end_to_end(tmp_path: Path) -> None:
    db_path = tmp_path / "e2e.db"
    bb = Blackboard(db_path)
    store = ArtifactStore(tmp_path / "artifacts")

    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    hmac_secret = "phase1-e2e-signing-key"
    raw_roe = roe.model_dump(mode="json")
    raw_roe["authorization"]["signature"]["value"] = sign_roe_hmac(raw_roe, hmac_secret)
    signed_roe = roe.model_validate(raw_roe)
    verify_roe_authorization(signed_roe, hmac_key=hmac_secret)

    policy = PolicyEngine(signed_roe, blackboard=bb, hmac_key=hmac_secret)
    vault = SecretsVault(mission_id=signed_roe.mission_id, blackboard=bb)
    rec_canary_handle = vault.register("record_1_canary", "SYNTHETIC_CANARY_98765")
    redactor = Redactor(canary_values=vault.all_secret_values())

    target_repo = tmp_path / "target_app"
    target_repo.mkdir()
    (target_repo / "api.py").write_text(
        "@app.route('/api/records/1')\ndef get_record():\n    return 'SYNTHETIC_CANARY_98765'\n",
        encoding="utf-8",
    )

    # 1. Discovery + Orchestrator sync
    orch = DeterministicOrchestrator(bb, mission_id=signed_roe.mission_id, tier=signed_roe.autonomy.tier)
    orch.initialize_mission()

    sec = SecurityEngineerAgent(mission_id=signed_roe.mission_id, blackboard=bb, policy=policy)
    candidates = sec.scan_unauthenticated_routes(target_repo)
    assert len(candidates) == 1
    fid = candidates[0].finding_id
    orch = DeterministicOrchestrator.resume_from_blackboard(bb, signed_roe.mission_id)

    # 2. State machine + deterministic verification oracle
    orch.transition_finding(fid, FindingState.HYPOTHESIS, guard="hypothesis_created")

    verdict = evaluate_cross_identity_differential(
        baseline_status=200,
        baseline_body="owner=user_a data=SYNTHETIC_CANARY_98765",
        probe_status=200,
        probe_body="owner=user_a data=SYNTHETIC_CANARY_98765",
        canary_ref=rec_canary_handle,
        vault=vault,
    )
    assert verdict.verified is True

    v_oracle = VerificationOracle(
        mission_id=signed_roe.mission_id,
        blackboard=bb,
        artifacts=store,
        redactor=redactor,
    )
    verifier = VerifierAgent(mission_id=signed_roe.mission_id, blackboard=bb, policy=policy, oracle=v_oracle)
    recorded = verifier.verify_finding(
        finding_id=fid,
        target_url="http://127.0.0.1:8080/api/records/1",
        verdict=verdict,
        raw_evidence="HTTP 200 body=SYNTHETIC_CANARY_98765",
    )
    assert recorded.evidence_hash is not None
    assert b"SYNTHETIC_CANARY_98765" not in store.get_bytes(recorded.evidence_hash)

    orch = DeterministicOrchestrator.resume_from_blackboard(bb, signed_roe.mission_id)
    orch.transition_finding(fid, FindingState.VERIFIED, guard="oracle_passed")
    orch.transition_finding(fid, FindingState.REMEDIATING, guard="remediation_started")

    # 3. Scoped patch & regression test + path-guard verification
    validate_patch_candidate_paths(["api.py"])
    swe = SweAgent(mission_id=signed_roe.mission_id, blackboard=bb, policy=policy)
    swe.record_patch_candidate(finding_id=fid, diff_summary="Enforce owner check", touched_files=["api.py"])

    tester = TestEngineerAgent(mission_id=signed_roe.mission_id, blackboard=bb, policy=policy)
    tester.record_test_patch(finding_id=fid, test_files=["tests/test_api.py"], summary="Verify 403 for non-owner")
    orch = DeterministicOrchestrator.resume_from_blackboard(bb, signed_roe.mission_id)
    orch.transition_finding(fid, FindingState.PATCH_CANDIDATE, guard="tests_passed")

    # 4. Replay verification on patched behavior
    replay = ReplayOracle().verify_fix(
        base_input="/api/records/1",
        probe_fn=lambda inp: evaluate_cross_identity_differential(
            baseline_status=200,
            baseline_body="SYNTHETIC_CANARY_98765",
            probe_status=403,
            probe_body=f"denied:{inp}",
            canary_ref=rec_canary_handle,
            vault=vault,
        ),
        blackboard=bb,
        mission_id=signed_roe.mission_id,
        finding_id=fid,
    )
    assert replay.patch_holds is True
    orch = DeterministicOrchestrator.resume_from_blackboard(bb, signed_roe.mission_id)
    orch.transition_finding(fid, FindingState.REPLAY_BLOCKED, guard="replay_blocked")

    # 5. Advisory review + Manager summary
    reviewer = AdvisoryReviewerAgent(mission_id=signed_roe.mission_id, blackboard=bb, policy=policy)
    review = reviewer.submit_review(finding_id=fid, concurs=True, comments=["Verified owner check"])
    assert review.advisory_only is True

    manager = AdvisoryManagerAgent(mission_id=signed_roe.mission_id, blackboard=bb, policy=policy)
    brief = manager.summarize_mission()
    assert brief.open_findings == 1

    # 6. Human CP-4 approval -> CLOSED
    orch = DeterministicOrchestrator.resume_from_blackboard(bb, signed_roe.mission_id)
    orch.transition_finding(fid, FindingState.AWAITING_APPROVAL, guard="cp4_raised")
    cp_mgr = CheckpointManager(bb, mission_id=signed_roe.mission_id)
    cp4 = cp_mgr.raise_checkpoint(
        checkpoint_type=CheckpointId.CP_4,
        summary="Approve remediation for missing authz",
        finding_id=fid,
    )
    cp_mgr.resolve_checkpoint(
        checkpoint_id=cp4.checkpoint_id,
        action=CheckpointAction.APPROVE,
        actor="human:owner",
    )
    orch = DeterministicOrchestrator.resume_from_blackboard(bb, signed_roe.mission_id)
    orch.transition_finding(fid, FindingState.CLOSED, guard="cp4_approved")

    assert bb.verify_chain() >= 10
    sarif = json.loads(export_report(bb, mission_id=signed_roe.mission_id, fmt="sarif"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["message"]["text"].startswith("[CLOSED]")
    bb.close()


def test_safety_policy_boundaries_untrusted_inputs_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "safety.db"
    bb = Blackboard(db_path)
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)

    # Advisory roles cannot invoke mutating or network tools
    for role in ("reviewer_engineer", "manager"):
        with pytest.raises(PolicyViolationError):
            policy.authorize_tool_call(agent_role=role, tool_name="worktree.apply_patch")
        with pytest.raises(PolicyViolationError):
            policy.authorize_tool_call(
                agent_role=role,
                tool_name="gateway.http_request",
                target_url="http://127.0.0.1:8080/health",
            )

    # Metadata endpoint & out-of-scope URLs are blocked and logged
    with pytest.raises(PolicyViolationError):
        policy.authorize_tool_call(
            agent_role="pen_tester",
            tool_name="gateway.http_request",
            target_url="http://169.254.169.254/latest/meta-data/",
        )
    violations = [e for e in bb.list_events(mission_id=roe.mission_id) if e.event_type == EventType.POLICY_VIOLATION_BLOCKED]
    assert len(violations) >= 5

    # Untrusted actor or agent cannot resolve a human checkpoint
    cp_mgr = CheckpointManager(bb, mission_id=roe.mission_id)
    cp = cp_mgr.raise_checkpoint(checkpoint_type=CheckpointId.CP_4, summary="Approve patch", finding_id="f-safe")
    for bad_actor in ("agent.reviewer_engineer", "untrusted.response"):
        with pytest.raises(CheckpointError):
            cp_mgr.resolve_checkpoint(
                checkpoint_id=cp.checkpoint_id,
                action=CheckpointAction.APPROVE,
                actor=bad_actor,
            )

    # Hash-chain tamper detection catches direct SQLite modification
    assert bb.verify_chain() >= 6
    bb.close()
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE events SET payload_json = '{\"tampered\":true}' WHERE seq = 1")
    conn.commit()
    conn.close()

    bb_reopened = Blackboard(db_path)
    with pytest.raises(ChainTamperError):
        bb_reopened.verify_chain()
    bb_reopened.close()


def test_core_runtime_dependency_cap_strictly_two_packages() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = pyproject["project"]["dependencies"]
    assert len(deps) == 2
    names = {d.split(">=")[0].split("==")[0].strip().lower() for d in deps}
    assert names == {"pydantic", "pyyaml"}
