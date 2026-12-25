"""Regression tests for v0.1.2 Commit 2: canonical oracle allowlist, HMAC oracle MAC, and strict human identity."""

from __future__ import annotations

from pathlib import Path

import pytest

from jamie.checkpoints.approvals import MultiChannelApprovalRouter, SignedApprovalToken, sign_approval_token
from jamie.checkpoints.manager import CheckpointError, CheckpointManager
from jamie.core.artifacts import ArtifactStore
from jamie.core.blackboard import Blackboard, UnauthorizedEventWriterError
from jamie.core.schemas import CheckpointAction, CheckpointId, EventType
from jamie.oracles.predicates import PredicateVerdict
from jamie.oracles.runner import VerificationOracle


def test_oracle_rogue_and_unauthenticated_oracle_writes_are_blocked(tmp_path: Path) -> None:
    secret = b"per-mission-oracle-hmac-key"
    bb = Blackboard(tmp_path / "mac.db", oracle_secret=secret)
    store = ArtifactStore(tmp_path / "artifacts")

    # Arbitrary oracle.rogue is always rejected
    with pytest.raises(UnauthorizedEventWriterError):
        bb.append_event(
            mission_id="m-mac",
            actor="oracle.rogue",
            event_type=EventType.ORACLE_PASSED,
            payload={"verified": True},
            finding_id="f-1",
        )

    # Even canonical actor name fails without the in-process oracle_secret MAC
    with pytest.raises(UnauthorizedEventWriterError, match="HMAC writer authentication"):
        bb.append_event(
            mission_id="m-mac",
            actor="oracle.verification",
            event_type=EventType.ORACLE_PASSED,
            payload={"verified": True},
            finding_id="f-1",
        )

    # Legitimate VerificationOracle holding oracle_secret succeeds
    oracle = VerificationOracle(
        mission_id="m-mac",
        blackboard=bb,
        artifacts=store,
        oracle_secret=secret,
    )
    verdict = oracle.record_verdict(
        finding_id="f-1",
        verdict=PredicateVerdict(predicate_type="canary_row", verified=True, detail="hit"),
        raw_evidence="evidence",
    )
    assert verdict.verified is True
    bb.close()


def test_human_agent_impersonation_and_require_signed_approvals(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "cp_strict.db")
    mgr = CheckpointManager(bb, mission_id="m-strict", require_signed_approvals=True)
    cp = mgr.raise_checkpoint(checkpoint_type=CheckpointId.CP_4, summary="Approve", finding_id="f-1")

    # Impersonating an agent role with a human: prefix must fail
    for imp in ("human:pen_tester", "cli:swe_agent", "slack:reviewer_engineer", "human:orchestrator"):
        with pytest.raises(CheckpointError):
            mgr.resolve_checkpoint(
                checkpoint_id=cp.checkpoint_id,
                action=CheckpointAction.APPROVE,
                actor=imp,
                signed_verified=True,
            )

    # Unsigned direct resolve fails when require_signed_approvals=True
    with pytest.raises(CheckpointError, match="HMAC-signed approvals"):
        mgr.resolve_checkpoint(
            checkpoint_id=cp.checkpoint_id,
            action=CheckpointAction.APPROVE,
            actor="human:juan",
        )

    # Signed approval via MultiChannelApprovalRouter succeeds
    router = MultiChannelApprovalRouter(mgr, channel_secrets={"cli": "cli-secret"})
    tok = sign_approval_token(
        SignedApprovalToken(
            channel="cli",
            checkpoint_id=cp.checkpoint_id,
            action=CheckpointAction.APPROVE,
            actor="juan",
            nonce="nonce-c2-1",
        ),
        "cli-secret",
    )
    res = router.process_approval(tok)
    assert res.status == "RESOLVED"
    bb.close()
