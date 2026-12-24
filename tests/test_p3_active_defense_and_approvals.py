"""Tests for P3.2 Tier 3 Active Defense (CP-5, corroboration, signed playbooks, TTL rollback) and approvals."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from jamie.checkpoints.approvals import MultiChannelApprovalRouter, SignedApprovalToken, sign_approval_token
from jamie.checkpoints.manager import CheckpointError, CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointAction
from jamie.defense.active import (
    ActiveDefenseController,
    ActiveDefenseError,
    SignedPlaybook,
    TelemetrySignal,
    sign_playbook,
)


def test_tier3_active_defense_corroboration_cp5_dry_run_and_ttl_rollback(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "ad.db")
    cp_mgr = CheckpointManager(bb, mission_id="m-t3")
    secret = "playbook-signing-key"
    ctrl = ActiveDefenseController(
        mission_id="m-t3",
        autonomy_tier=3,
        blackboard=bb,
        checkpoint_manager=cp_mgr,
        playbook_secret=secret,
    )

    pb_unsigned = SignedPlaybook(
        playbook_id="pb-block-1",
        action="revoke_token",
        target="session-abc",
        ttl_s=300,
        rollback_action="restore_token",
        signer="secops",
    )
    sig1 = TelemetrySignal(source_id="siem-1", indicator="session-abc", observed_at_utc="2026-06-01T00:00:00Z")
    sig2 = TelemetrySignal(source_id="edr-1", indicator="session-abc", observed_at_utc="2026-06-01T00:00:05Z")

    # Unsigned playbook rejected
    with pytest.raises(ActiveDefenseError):
        ctrl.simulate_dry_run(playbook=pb_unsigned, signals=[sig1, sig2])

    pb = sign_playbook(pb_unsigned, secret)

    # Single-source telemetry rejected (requires >=2 independent sources)
    with pytest.raises(ActiveDefenseError):
        ctrl.simulate_dry_run(playbook=pb, signals=[sig1])

    # Dry-run succeeds with 2 sources + signed playbook
    t0 = datetime(2026, 6, 1, 0, 1, 0, tzinfo=UTC)
    dry = ctrl.simulate_dry_run(playbook=pb, signals=[sig1, sig2], now_utc=t0)
    assert dry.dry_run is True
    assert dry.status == "DRY_RUN"

    # Request CP-5 and verify unapproved CP-5 blocks execution
    cp5 = ctrl.request_cp5_approval(playbook=pb, signals=[sig1, sig2])
    applied: list[str] = []
    with pytest.raises(ActiveDefenseError):
        ctrl.execute(playbook=pb, signals=[sig1, sig2], cp5_checkpoint_id=cp5.checkpoint_id, apply_fn=lambda p: applied.append(p.playbook_id))

    # Multi-channel signed approval resolves CP-5 (and blocks replay)
    router = MultiChannelApprovalRouter(cp_mgr, channel_secrets={"slack": "slack-hmac-secret"})
    tok = sign_approval_token(
        SignedApprovalToken(
            channel="slack",
            checkpoint_id=cp5.checkpoint_id,
            action=CheckpointAction.APPROVE,
            actor="juan",
            nonce="nonce-101",
            note="Approved containment",
        ),
        "slack-hmac-secret",
    )
    resolved = router.process_approval(tok)
    assert resolved.status == "RESOLVED"
    with pytest.raises(CheckpointError):
        router.process_approval(tok)

    # Live execution succeeds after CP-5 approval
    active = ctrl.execute(
        playbook=pb,
        signals=[sig1, sig2],
        cp5_checkpoint_id=cp5.checkpoint_id,
        apply_fn=lambda p: applied.append(p.playbook_id),
        now_utc=t0,
    )
    assert applied == ["pb-block-1"]
    assert active.status == "ACTIVE"

    # Auto-rollback after TTL expires
    rolled_back: list[str] = []
    rolled = ctrl.rollback_expired(
        rollback_fn=lambda pid: rolled_back.append(pid),
        now_utc=t0 + timedelta(seconds=301),
    )
    assert len(rolled) == 1
    assert rolled[0].status == "ROLLED_BACK"
    assert rolled_back == ["pb-block-1"]
    bb.close()
