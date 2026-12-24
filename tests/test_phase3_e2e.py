"""Phase 3 full-phase end-to-end verification across daemon, Tier 3 Active Defense, enterprise adapters, and plugins."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

from jamie.agents.optional_plugins import ComplianceAnalystAgent, ForensicsAnalystAgent
from jamie.checkpoints.approvals import MultiChannelApprovalRouter, SignedApprovalToken, sign_approval_token
from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import Candidate, CheckpointAction, EventRecord, EventType
from jamie.defense.active import ActiveDefenseController, SignedPlaybook, TelemetrySignal, sign_playbook
from jamie.integrations.enterprise import (
    InMemoryEdrAdapter,
    InMemorySiemAdapter,
    InMemoryTicketingAdapter,
    SiemAlert,
)
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe
from jamie.runtime.daemon import EventDrivenDaemon

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_phase3_full_active_defense_daemon_and_plugins_e2e(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "p3_e2e.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    cp_mgr = CheckpointManager(bb, mission_id=roe.mission_id)

    siem = InMemorySiemAdapter()
    edr = InMemoryEdrAdapter()
    tickets = InMemoryTicketingAdapter()

    daemon = EventDrivenDaemon(bb, mission_id=roe.mission_id, poll_interval_s=0.01)

    def _on_cp(ev: EventRecord) -> None:
        siem.emit_alert(
            SiemAlert(
                alert_id=f"alert-{ev.seq}",
                source="jamie.daemon",
                severity="high",
                summary=str(ev.payload.get("summary", "checkpoint raised")),
            )
        )

    def _on_cand(ev: EventRecord) -> None:
        tickets.create_ticket(
            title=str(ev.payload.get("title", "finding")),
            finding_id=str(ev.finding_id or "unknown"),
        )

    daemon.subscribe(EventType.CHECKPOINT_RAISED, _on_cp)
    daemon.subscribe(EventType.CANDIDATE_CREATED, _on_cand)

    # 1. Seed a finding candidate
    cand = Candidate(
        finding_id="f-p3-1",
        asset_id="prod-gw",
        sink_symbol="handle_req",
        file_path="gw/app.py",
        cwe="CWE-862",
        title="Unauthorized access on prod-gw",
        source_tool="ast_routes",
    )
    bb.append_event(
        mission_id=roe.mission_id,
        actor="security_engineer",
        event_type=EventType.CANDIDATE_CREATED,
        payload=cand.model_dump(mode="json"),
        finding_id=cand.finding_id,
    )

    # 2. Tier 3 Active Defense: corroboration + signed playbook + CP-5 + multi-channel approval
    secret = "p3-e2e-playbook-secret"
    ctrl = ActiveDefenseController(
        mission_id=roe.mission_id,
        autonomy_tier=3,
        blackboard=bb,
        checkpoint_manager=cp_mgr,
        playbook_secret=secret,
    )
    pb = sign_playbook(
        SignedPlaybook(
            playbook_id="pb-e2e-1",
            action="isolate_container",
            target="host-prod-9",
            ttl_s=600,
            rollback_action="restore_container",
            signer="secops",
        ),
        secret,
    )
    signals = [
        TelemetrySignal(source_id="siem-prod", indicator="host-prod-9", observed_at_utc="2026-06-01T00:00:00Z"),
        TelemetrySignal(source_id="edr-prod", indicator="host-prod-9", observed_at_utc="2026-06-01T00:00:02Z"),
    ]
    cp5 = ctrl.request_cp5_approval(playbook=pb, signals=signals, finding_id=cand.finding_id)

    # Daemon processes CANDIDATE_CREATED and CHECKPOINT_RAISED
    stats = asyncio.run(daemon.run(max_cycles=1))
    assert stats.events_dispatched == 2
    assert len(siem.alerts) == 1
    assert len(tickets.tickets) == 1

    # Human approves CP-5 over signed webhook channel
    router = MultiChannelApprovalRouter(cp_mgr, channel_secrets={"webhook": "wh-secret"})
    tok = sign_approval_token(
        SignedApprovalToken(
            channel="webhook",
            checkpoint_id=cp5.checkpoint_id,
            action=CheckpointAction.APPROVE,
            actor="oncall-lead",
            nonce="nonce-p3-e2e",
        ),
        "wh-secret",
    )
    router.process_approval(tok)

    # Execute containment in EDR and verify TTL auto-rollback
    t0 = datetime(2026, 6, 1, 0, 1, 0, tzinfo=UTC)
    containment_ids: dict[str, str] = {}
    exec_rec = ctrl.execute(
        playbook=pb,
        signals=signals,
        cp5_checkpoint_id=cp5.checkpoint_id,
        apply_fn=lambda p: containment_ids.__setitem__(
            p.playbook_id, edr.apply_containment(host_id=p.target, action=p.action)
        ),
        now_utc=t0,
    )
    assert exec_rec.status == "ACTIVE"
    assert len(edr.active) == 1

    rolled = ctrl.rollback_expired(
        rollback_fn=lambda pid: edr.revert_containment(containment_id=containment_ids[pid]),
        now_utc=t0 + timedelta(seconds=601),
    )
    assert len(rolled) == 1
    assert len(edr.active) == 0

    # 3. Forensics timeline + Compliance mapping
    forensics = ForensicsAnalystAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    timeline = forensics.reconstruct_timeline()
    assert timeline.chain_verified_events >= 5

    compliance = ComplianceAnalystAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    controls = compliance.map_mission_controls()
    assert len(controls) == 1
    assert "NIST-AC-3" in controls[0].controls
    bb.close()
