"""Regression tests for Commit 2: human actor allowlist, CP-5 playbook binding, TTL cap, and restart persistence."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from jamie.checkpoints.approvals import MultiChannelApprovalRouter, SignedApprovalToken, sign_approval_token
from jamie.checkpoints.manager import CheckpointError, CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointAction, CheckpointId
from jamie.defense.active import (
    ActiveDefenseController,
    ActiveDefenseError,
    SignedPlaybook,
    TelemetrySignal,
    sign_playbook,
)


def test_checkpoint_resolve_enforces_strict_human_allowlist(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "cp.db")
    mgr = CheckpointManager(bb, mission_id="m-cp-allow")
    cp = mgr.raise_checkpoint(checkpoint_type=CheckpointId.CP_4, summary="Approve patch", finding_id="f-1")

    for bad_actor in ("pen_tester", "swe_agent", "agent.reviewer", "untrusted", "human:", ""):
        with pytest.raises(CheckpointError):
            mgr.resolve_checkpoint(checkpoint_id=cp.checkpoint_id, action=CheckpointAction.APPROVE, actor=bad_actor)

    ok = mgr.resolve_checkpoint(checkpoint_id=cp.checkpoint_id, action=CheckpointAction.APPROVE, actor="human:juan")
    assert ok.status == "RESOLVED"
    bb.close()


def test_cp5_playbook_binding_ttl_cap_single_use_and_restart_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "t3.db"
    secret = "t3-secret"
    signals = [
        TelemetrySignal(source_id="siem-1", indicator="10.1.2.3", observed_at_utc="2026-06-01T00:00:00Z"),
        TelemetrySignal(source_id="edr-1", indicator="10.1.2.3", observed_at_utc="2026-06-01T00:00:05Z"),
    ]

    # 31-year TTL must be rejected by schema validation
    with pytest.raises(ValidationError):
        SignedPlaybook(
            playbook_id="pb-forever",
            action="isolate_pod",
            target="prod/payments-db",
            ttl_s=1_000_000_000,
            rollback_action="restore_pod",
            signer="secops",
        )

    pb_harmless = sign_playbook(
        SignedPlaybook(
            playbook_id="pb-block-ip",
            action="block_ip",
            target="203.0.113.5",
            ttl_s=300,
            rollback_action="unblock_ip",
            signer="secops",
        ),
        secret,
    )
    pb_swapped = sign_playbook(
        SignedPlaybook(
            playbook_id="pb-isolate-db",
            action="isolate_pod",
            target="prod/payments-db",
            ttl_s=300,
            rollback_action="restore_pod",
            signer="secops",
        ),
        secret,
    )

    bb = Blackboard(db_path)
    cp_mgr = CheckpointManager(bb, mission_id="m-t3-bind")
    ctrl = ActiveDefenseController(
        mission_id="m-t3-bind",
        autonomy_tier=3,
        blackboard=bb,
        checkpoint_manager=cp_mgr,
        playbook_secret=secret,
    )
    cp5 = ctrl.request_cp5_approval(playbook=pb_harmless, signals=signals)

    router = MultiChannelApprovalRouter(cp_mgr, channel_secrets={"slack": "s-key"})
    tok = sign_approval_token(
        SignedApprovalToken(
            channel="slack",
            checkpoint_id=cp5.checkpoint_id,
            action=CheckpointAction.APPROVE,
            actor="juan",
            nonce="nonce-persist-1",
        ),
        "s-key",
    )
    router.process_approval(tok)

    # Swapping to a different playbook using the same CP-5 approval must fail
    with pytest.raises(ActiveDefenseError, match="bound to playbook"):
        ctrl.execute(
            playbook=pb_swapped,
            signals=signals,
            cp5_checkpoint_id=cp5.checkpoint_id,
            apply_fn=lambda p: None,
        )

    # First execution of the bound playbook succeeds
    t0 = datetime(2026, 6, 1, 0, 1, 0, tzinfo=UTC)
    applied: list[str] = []
    ctrl.execute(
        playbook=pb_harmless,
        signals=signals,
        cp5_checkpoint_id=cp5.checkpoint_id,
        apply_fn=lambda p: applied.append(p.playbook_id),
        now_utc=t0,
    )
    assert applied == ["pb-block-ip"]
    bb.close()

    # Simulate process restart: new Blackboard, CheckpointManager, Router, ActiveDefenseController
    bb2 = Blackboard(db_path)
    cp_mgr2 = CheckpointManager(bb2, mission_id="m-t3-bind")
    router2 = MultiChannelApprovalRouter(cp_mgr2, channel_secrets={"slack": "s-key"})
    ctrl2 = ActiveDefenseController(
        mission_id="m-t3-bind",
        autonomy_tier=3,
        blackboard=bb2,
        checkpoint_manager=cp_mgr2,
        playbook_secret=secret,
    )

    # Reusing the same nonce after restart must fail
    with pytest.raises(CheckpointError, match="Replay detected"):
        router2.process_approval(tok)

    # Reusing the same CP-5 approval after restart must fail
    with pytest.raises(ActiveDefenseError, match="already been consumed"):
        ctrl2.execute(
            playbook=pb_harmless,
            signals=signals,
            cp5_checkpoint_id=cp5.checkpoint_id,
            apply_fn=lambda p: applied.append(p.playbook_id),
        )

    # TTL auto-rollback still fires after restart
    rolled_back: list[str] = []
    rolled = ctrl2.rollback_expired(
        rollback_fn=lambda pid: rolled_back.append(pid),
        now_utc=t0 + timedelta(seconds=301),
    )
    assert rolled_back == ["pb-block-ip"]
    assert len(rolled) == 1
    bb2.close()
