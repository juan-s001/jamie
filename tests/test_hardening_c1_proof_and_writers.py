"""Regression tests for Commit 1: Blackboard proof enforcement and trusted event writers."""

from __future__ import annotations

from pathlib import Path

import pytest

from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard, UnauthorizedEventWriterError
from jamie.core.schemas import Candidate, CheckpointAction, CheckpointId, EventType, FindingState
from jamie.core.state_machine import DeterministicOrchestrator, InvalidTransitionError
from jamie.oracles.predicates import PredicateVerdict
from jamie.oracles.runner import ReplayOracle


def _seed_finding(bb: Blackboard, orch: DeterministicOrchestrator, fid: str = "f-proof-1") -> None:
    cand = Candidate(
        finding_id=fid,
        asset_id="app",
        sink_symbol="handler",
        file_path="app.py",
        cwe="CWE-862",
        title="Unauth route",
        source_tool="ast_routes",
    )
    orch.register_candidate(cand)


def test_cannot_verify_or_close_finding_with_trust_me_guard(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "proof.db")
    orch = DeterministicOrchestrator(bb, mission_id="m-proof", tier=2)
    orch.initialize_mission()
    _seed_finding(bb, orch)

    # Arbitrary actor cannot execute state transitions
    with pytest.raises(InvalidTransitionError):
        orch.transition_finding("f-proof-1", FindingState.HYPOTHESIS, guard="trust me", actor="pen_tester")

    orch.transition_finding("f-proof-1", FindingState.HYPOTHESIS, guard="hypothesis_created")

    # HYPOTHESIS -> VERIFIED must fail without an oracle.* ORACLE_PASSED event
    with pytest.raises(InvalidTransitionError):
        orch.transition_finding("f-proof-1", FindingState.VERIFIED, guard="trust me")

    # Forging ORACLE_PASSED as pen_tester is blocked at the Blackboard writer gate
    with pytest.raises(UnauthorizedEventWriterError):
        bb.append_event(
            mission_id="m-proof",
            actor="pen_tester",
            event_type=EventType.ORACLE_PASSED,
            payload={"verified": True},
            finding_id="f-proof-1",
        )

    # Real oracle.* ORACLE_PASSED allows VERIFIED
    bb.append_event(
        mission_id="m-proof",
        actor="oracle.verification",
        event_type=EventType.ORACLE_PASSED,
        payload={"verified": True, "predicate_type": "canary_row"},
        finding_id="f-proof-1",
    )
    orch = DeterministicOrchestrator.resume_from_blackboard(bb, "m-proof")
    orch.transition_finding("f-proof-1", FindingState.VERIFIED, guard="oracle_passed")
    orch.transition_finding("f-proof-1", FindingState.REMEDIATING, guard="remediation_started")
    orch.transition_finding("f-proof-1", FindingState.PATCH_CANDIDATE, guard="tests_passed")

    # PATCH_CANDIDATE -> REPLAY_BLOCKED must fail without oracle.replay pass
    with pytest.raises(InvalidTransitionError):
        orch.transition_finding("f-proof-1", FindingState.REPLAY_BLOCKED, guard="trust me")

    ReplayOracle().verify_fix(
        base_input="sample",
        probe_fn=lambda inp: PredicateVerdict(predicate_type="canary_row", verified=False, detail=inp),
        blackboard=bb,
        mission_id="m-proof",
        finding_id="f-proof-1",
    )
    orch = DeterministicOrchestrator.resume_from_blackboard(bb, "m-proof")
    orch.transition_finding("f-proof-1", FindingState.REPLAY_BLOCKED, guard="replay_blocked")
    orch.transition_finding("f-proof-1", FindingState.AWAITING_APPROVAL, guard="cp4_raised")

    # AWAITING_APPROVAL -> CLOSED must fail without human CHECKPOINT_RESOLVED APPROVE
    with pytest.raises(InvalidTransitionError):
        orch.transition_finding("f-proof-1", FindingState.CLOSED, guard="trust me")

    cp_mgr = CheckpointManager(bb, mission_id="m-proof")
    cp4 = cp_mgr.raise_checkpoint(checkpoint_type=CheckpointId.CP_4, summary="Approve fix", finding_id="f-proof-1")
    cp_mgr.resolve_checkpoint(checkpoint_id=cp4.checkpoint_id, action=CheckpointAction.APPROVE, actor="human:juan")

    orch = DeterministicOrchestrator.resume_from_blackboard(bb, "m-proof")
    orch.transition_finding("f-proof-1", FindingState.CLOSED, guard="cp4_approved")
    assert orch.mission.findings["f-proof-1"].state == FindingState.CLOSED
    bb.close()


def test_blackboard_blocks_forged_privileged_events(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "forged.db")
    with pytest.raises(UnauthorizedEventWriterError):
        bb.append_event(
            mission_id="m1",
            actor="swe_agent",
            event_type=EventType.CHECKPOINT_RESOLVED,
            payload={"action": "APPROVE"},
        )
    with pytest.raises(UnauthorizedEventWriterError):
        bb.append_event(
            mission_id="m1",
            actor="reviewer_engineer",
            event_type=EventType.FINDING_STATE_CHANGED,
            payload={"from": "CANDIDATE", "to": "CLOSED"},
        )
    with pytest.raises(UnauthorizedEventWriterError):
        bb.append_event(
            mission_id="m1",
            actor="pen_tester",
            event_type=EventType.ACTIVE_DEFENSE_APPLIED,
            payload={"playbook_id": "pb-1"},
        )
    bb.close()
