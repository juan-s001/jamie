"""Tier 3 Active Defense controller: >=2 corroboration, signed playbooks, CP-5 gate, dry-run, TTL auto-rollback."""

from __future__ import annotations

import hashlib
import hmac
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from jamie.checkpoints.manager import CheckpointManager, CheckpointRecord
from jamie.core.blackboard import Blackboard, canonical_json
from jamie.core.schemas import CheckpointAction, CheckpointId, EventType, StrictModel


class ActiveDefenseError(PermissionError):
    """Raised when Tier 3 active-defense invariants are violated."""


class TelemetrySignal(StrictModel):
    source_id: str
    indicator: str
    observed_at_utc: str


class SignedPlaybook(StrictModel):
    playbook_id: str
    action: str  # e.g. block_ip | revoke_token | isolate_pod
    target: str
    ttl_s: int = 900
    rollback_action: str
    signer: str
    signature_hex: str = ""


class ActiveDefenseExecution(StrictModel):
    execution_id: str
    playbook_id: str
    dry_run: bool
    status: str  # DRY_RUN | ACTIVE | ROLLED_BACK
    applied_at_utc: str
    expires_at_utc: str
    rolled_back_at_utc: str | None = None


def _playbook_signing_bytes(playbook: SignedPlaybook) -> bytes:
    data = playbook.model_dump(mode="json")
    data.pop("signature_hex", None)
    return canonical_json(data).encode("utf-8")


def sign_playbook(playbook: SignedPlaybook, secret_key: str) -> SignedPlaybook:
    sig = hmac.new(secret_key.encode("utf-8"), _playbook_signing_bytes(playbook), hashlib.sha256).hexdigest()
    return playbook.model_copy(update={"signature_hex": sig})


def verify_playbook(playbook: SignedPlaybook, secret_key: str) -> None:
    if not playbook.signature_hex:
        raise ActiveDefenseError(f"Playbook {playbook.playbook_id!r} is unsigned")
    expected = hmac.new(secret_key.encode("utf-8"), _playbook_signing_bytes(playbook), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(playbook.signature_hex, expected):
        raise ActiveDefenseError(f"Playbook {playbook.playbook_id!r} signature verification failed")


class ActiveDefenseController:
    """Enforces Tier 3 guardrails: >=2 independent signals, signed playbooks, CP-5, dry-run, and TTL rollback."""

    def __init__(
        self,
        *,
        mission_id: str,
        autonomy_tier: int,
        blackboard: Blackboard,
        checkpoint_manager: CheckpointManager,
        playbook_secret: str,
    ) -> None:
        self._mission_id = mission_id
        self._tier = autonomy_tier
        self._bb = blackboard
        self._cp = checkpoint_manager
        self._secret = playbook_secret
        self._executions: dict[str, ActiveDefenseExecution] = {}

    def _require_tier3(self) -> None:
        if self._tier < 3:
            raise ActiveDefenseError(f"Active Defense requires autonomy tier 3 (current tier={self._tier})")

    def verify_corroboration(self, signals: list[TelemetrySignal], *, min_sources: int = 2) -> None:
        distinct_sources = {s.source_id for s in signals if s.source_id}
        if len(distinct_sources) < min_sources:
            raise ActiveDefenseError(
                f"Active Defense requires >= {min_sources} independent telemetry sources "
                f"(got {len(distinct_sources)})"
            )

    def simulate_dry_run(
        self,
        *,
        playbook: SignedPlaybook,
        signals: list[TelemetrySignal],
        now_utc: datetime | None = None,
    ) -> ActiveDefenseExecution:
        self._require_tier3()
        verify_playbook(playbook, self._secret)
        self.verify_corroboration(signals)
        now = now_utc or datetime.now(UTC)
        exp = now + timedelta(seconds=playbook.ttl_s)
        return ActiveDefenseExecution(
            execution_id=f"dry-{uuid.uuid4().hex[:8]}",
            playbook_id=playbook.playbook_id,
            dry_run=True,
            status="DRY_RUN",
            applied_at_utc=now.isoformat().replace("+00:00", "Z"),
            expires_at_utc=exp.isoformat().replace("+00:00", "Z"),
        )

    def request_cp5_approval(
        self,
        *,
        playbook: SignedPlaybook,
        signals: list[TelemetrySignal],
        finding_id: str | None = None,
    ) -> CheckpointRecord:
        self._require_tier3()
        verify_playbook(playbook, self._secret)
        self.verify_corroboration(signals)
        return self._cp.raise_checkpoint(
            checkpoint_type=CheckpointId.CP_5,
            summary=f"Approve Tier 3 playbook {playbook.playbook_id}: {playbook.action} on {playbook.target} (TTL {playbook.ttl_s}s)",
            finding_id=finding_id,
            actor="active_defense",
        )

    def execute(
        self,
        *,
        playbook: SignedPlaybook,
        signals: list[TelemetrySignal],
        cp5_checkpoint_id: str,
        apply_fn: Callable[[SignedPlaybook], None],
        now_utc: datetime | None = None,
    ) -> ActiveDefenseExecution:
        self._require_tier3()
        verify_playbook(playbook, self._secret)
        self.verify_corroboration(signals)

        cp = self._cp.get_checkpoint(cp5_checkpoint_id)
        if cp.checkpoint_type != CheckpointId.CP_5 or cp.status != "RESOLVED" or cp.action != CheckpointAction.APPROVE:
            raise ActiveDefenseError(f"CP-5 checkpoint {cp5_checkpoint_id!r} is not APPROVED")

        apply_fn(playbook)
        now = now_utc or datetime.now(UTC)
        exp = now + timedelta(seconds=playbook.ttl_s)
        exec_rec = ActiveDefenseExecution(
            execution_id=f"act-{uuid.uuid4().hex[:8]}",
            playbook_id=playbook.playbook_id,
            dry_run=False,
            status="ACTIVE",
            applied_at_utc=now.isoformat().replace("+00:00", "Z"),
            expires_at_utc=exp.isoformat().replace("+00:00", "Z"),
        )
        self._executions[exec_rec.execution_id] = exec_rec
        self._bb.append_event(
            mission_id=self._mission_id,
            actor="active_defense",
            event_type=EventType.ACTIVE_DEFENSE_APPLIED,
            payload={"kind": "active_defense_applied", **exec_rec.model_dump(mode="json")},
        )
        return exec_rec

    def rollback_expired(
        self,
        *,
        rollback_fn: Callable[[str], None],
        now_utc: datetime | None = None,
    ) -> list[ActiveDefenseExecution]:
        now = now_utc or datetime.now(UTC)
        rolled: list[ActiveDefenseExecution] = []
        for eid, rec in list(self._executions.items()):
            if rec.status != "ACTIVE":
                continue
            exp_dt = datetime.fromisoformat(rec.expires_at_utc.replace("Z", "+00:00"))
            if now >= exp_dt:
                rollback_fn(rec.playbook_id)
                updated = rec.model_copy(
                    update={
                        "status": "ROLLED_BACK",
                        "rolled_back_at_utc": now.isoformat().replace("+00:00", "Z"),
                    }
                )
                self._executions[eid] = updated
                self._bb.append_event(
                    mission_id=self._mission_id,
                    actor="active_defense.rollback",
                    event_type=EventType.ACTIVE_DEFENSE_ROLLED_BACK,
                    payload={"kind": "active_defense_rolled_back", **updated.model_dump(mode="json")},
                )
                rolled.append(updated)
        return rolled
