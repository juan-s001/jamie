"""Fail-closed human checkpoint manager backed by the hash-chained Blackboard."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import Field

from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointAction, CheckpointId, EventType, StrictModel

ALLOWED_HUMAN_ACTOR_PREFIXES: tuple[str, ...] = ("human:", "cli:", "slack:", "github:", "webhook:")


class CheckpointError(ValueError):
    """Raised on invalid checkpoint operations."""


def validate_human_actor(actor: str) -> str:
    """Strict allowlist check: actor must use an authenticated human/channel prefix and never match an agent role."""
    from jamie.core.blackboard import RESERVED_AGENT_IDENTITIES

    if not actor or not any(actor.startswith(p) for p in ALLOWED_HUMAN_ACTOR_PREFIXES):
        raise CheckpointError(
            f"Checkpoints require an authenticated human/channel actor "
            f"({', '.join(ALLOWED_HUMAN_ACTOR_PREFIXES)}<id>), got {actor!r}"
        )
    _, _, identity = actor.partition(":")
    ident = identity.strip()
    if not ident:
        raise CheckpointError(f"Human actor identity after prefix cannot be empty (got {actor!r})")
    if ident.lower() in RESERVED_AGENT_IDENTITIES:
        raise CheckpointError(f"Human actor identity {ident!r} cannot impersonate a reserved agent role")
    return actor


class CheckpointRecord(StrictModel):
    checkpoint_id: str
    checkpoint_type: CheckpointId
    mission_id: str
    finding_id: str | None = None
    summary: str
    status: str = "PENDING"  # PENDING | RESOLVED | EXPIRED
    action: CheckpointAction | None = None
    actor: str | None = None
    note: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at_utc: str
    expires_at_utc: str
    resolved_at_utc: str | None = None


class CheckpointManager:
    """Manages CP-1 through CP-6 human checkpoints on the Blackboard (fail-closed on timeout)."""

    def __init__(
        self,
        blackboard: Blackboard,
        *,
        mission_id: str,
        require_signed_approvals: bool = False,
    ) -> None:
        self._bb = blackboard
        self._mission_id = mission_id
        self._require_signed_approvals = require_signed_approvals

    @property
    def blackboard(self) -> Blackboard:
        return self._bb

    @property
    def mission_id(self) -> str:
        return self._mission_id

    def raise_checkpoint(
        self,
        *,
        checkpoint_type: CheckpointId,
        summary: str,
        finding_id: str | None = None,
        timeout_s: int = 3600,
        actor: str = "orchestrator",
        metadata: dict[str, Any] | None = None,
        now_utc: datetime | None = None,
    ) -> CheckpointRecord:
        now = now_utc or datetime.now(UTC)
        expires = now + timedelta(seconds=timeout_s)
        cp_id = f"{checkpoint_type.value.lower()}-{uuid.uuid4().hex[:10]}"
        record = CheckpointRecord(
            checkpoint_id=cp_id,
            checkpoint_type=checkpoint_type,
            mission_id=self._mission_id,
            finding_id=finding_id,
            summary=summary,
            status="PENDING",
            metadata=dict(metadata or {}),
            created_at_utc=now.isoformat().replace("+00:00", "Z"),
            expires_at_utc=expires.isoformat().replace("+00:00", "Z"),
        )
        self._bb.append_event(
            mission_id=self._mission_id,
            actor=actor,
            event_type=EventType.CHECKPOINT_RAISED,
            payload=record.model_dump(mode="json"),
            finding_id=finding_id,
        )
        return record

    def list_checkpoints(self, *, pending_only: bool = False) -> list[CheckpointRecord]:
        events = self._bb.list_events(mission_id=self._mission_id)
        by_id: dict[str, CheckpointRecord] = {}
        for ev in events:
            if ev.event_type == EventType.CHECKPOINT_RAISED:
                rec = CheckpointRecord.model_validate(ev.payload)
                by_id[rec.checkpoint_id] = rec
            elif ev.event_type == EventType.CHECKPOINT_RESOLVED:
                cp_id = str(ev.payload.get("checkpoint_id", ""))
                if cp_id in by_id:
                    by_id[cp_id] = by_id[cp_id].model_copy(
                        update={
                            "status": ev.payload.get("status", "RESOLVED"),
                            "action": CheckpointAction(ev.payload["action"]) if ev.payload.get("action") else None,
                            "actor": ev.payload.get("actor"),
                            "note": ev.payload.get("note"),
                            "resolved_at_utc": ev.payload.get("resolved_at_utc"),
                        }
                    )
        records = list(by_id.values())
        if pending_only:
            return [r for r in records if r.status == "PENDING"]
        return records

    def get_checkpoint(self, checkpoint_id: str) -> CheckpointRecord:
        for rec in self.list_checkpoints():
            if rec.checkpoint_id == checkpoint_id:
                return rec
        raise CheckpointError(f"Unknown checkpoint_id: {checkpoint_id!r}")

    def has_used_nonce(self, nonce: str) -> bool:
        """Check Blackboard CHECKPOINT_RESOLVED events for a previously consumed approval nonce."""
        for ev in self._bb.list_events(mission_id=self._mission_id):
            if ev.event_type == EventType.CHECKPOINT_RESOLVED and ev.payload.get("nonce") == nonce:
                return True
        return False

    def _mission_requires_signed_approvals(self) -> bool:
        for ev in self._bb.list_events(mission_id=self._mission_id):
            if ev.event_type == EventType.MISSION_CREATED:
                return bool(ev.payload.get("signed_approvals_required", False))
        return False

    def verify_mission_key(self, hmac_key: str) -> None:
        """Verify `hmac_key` against the mission's recorded `hmac_key_commitment` (if present)."""
        import hmac

        from jamie.core.blackboard import compute_key_commitment

        for ev in self._bb.list_events(mission_id=self._mission_id):
            if ev.event_type == EventType.MISSION_CREATED:
                commitment = ev.payload.get("hmac_key_commitment")
                if commitment:
                    expected = compute_key_commitment(hmac_key, self._mission_id)
                    if not hmac.compare_digest(str(commitment), expected):
                        raise CheckpointError(
                            f"Approval HMAC key does not match the authorized key for mission {self._mission_id!r}"
                        )
                return

    def resolve_checkpoint(
        self,
        *,
        checkpoint_id: str,
        action: CheckpointAction,
        actor: str,
        note: str | None = None,
        nonce: str | None = None,
        signed_verified: bool = False,
        approval_signature: str | None = None,
        approval_channel: str | None = None,
        now_utc: datetime | None = None,
    ) -> CheckpointRecord:
        if (self._require_signed_approvals or self._mission_requires_signed_approvals()) and not signed_verified:
            raise CheckpointError(
                "This mission requires HMAC-signed approvals via MultiChannelApprovalRouter (--hmac-key-env)"
            )
        rec = self.get_checkpoint(checkpoint_id)
        if rec.status != "PENDING":
            raise CheckpointError(f"Checkpoint {checkpoint_id!r} is already {rec.status}")
        validate_human_actor(actor)
        if nonce is not None and self.has_used_nonce(nonce):
            raise CheckpointError(f"Replay detected: nonce {nonce!r} already consumed")

        now = now_utc or datetime.now(UTC)
        resolved_ts = now.isoformat().replace("+00:00", "Z")
        payload: dict[str, Any] = {
            "checkpoint_id": checkpoint_id,
            "status": "RESOLVED",
            "action": action.value,
            "actor": actor,
            "note": note,
            "resolved_at_utc": resolved_ts,
        }
        if nonce is not None:
            payload["nonce"] = nonce
        if approval_signature is not None:
            payload["approval_signature"] = approval_signature
        if approval_channel is not None:
            payload["approval_channel"] = approval_channel

        self._bb.append_event(
            mission_id=self._mission_id,
            actor=actor,
            event_type=EventType.CHECKPOINT_RESOLVED,
            payload=payload,
            finding_id=rec.finding_id,
        )
        return self.get_checkpoint(checkpoint_id)

    def expire_overdue(self, *, now_utc: datetime | None = None) -> list[CheckpointRecord]:
        """Fail-closed expiry: any pending checkpoint past expires_at_utc resolves as EXPIRED + ABORT."""
        now = now_utc or datetime.now(UTC)
        expired: list[CheckpointRecord] = []
        for rec in self.list_checkpoints(pending_only=True):
            exp_dt = datetime.fromisoformat(rec.expires_at_utc.replace("Z", "+00:00"))
            if now > exp_dt:
                resolved_ts = now.isoformat().replace("+00:00", "Z")
                self._bb.append_event(
                    mission_id=self._mission_id,
                    actor="orchestrator.timeout",
                    event_type=EventType.CHECKPOINT_RESOLVED,
                    payload={
                        "checkpoint_id": rec.checkpoint_id,
                        "status": "EXPIRED",
                        "action": CheckpointAction.ABORT.value,
                        "actor": "orchestrator.timeout",
                        "note": "Checkpoint expired; fail-closed ABORT applied.",
                        "resolved_at_utc": resolved_ts,
                    },
                    finding_id=rec.finding_id,
                )
                expired.append(self.get_checkpoint(rec.checkpoint_id))
        return expired
