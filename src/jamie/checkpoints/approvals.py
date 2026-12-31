"""Multi-channel HMAC-authenticated human checkpoint approval router with persistent nonce replay protection."""

from __future__ import annotations

import hashlib
import hmac

from jamie.checkpoints.manager import CheckpointError, CheckpointManager, CheckpointRecord
from jamie.core.blackboard import canonical_json
from jamie.core.schemas import CheckpointAction, StrictModel


class SignedApprovalToken(StrictModel):
    channel: str  # cli | slack | github | webhook
    checkpoint_id: str
    action: CheckpointAction
    actor: str
    nonce: str
    note: str | None = None
    signature_hex: str = ""


def _approval_bytes(token: SignedApprovalToken) -> bytes:
    data = token.model_dump(mode="json")
    data.pop("signature_hex", None)
    return canonical_json(data).encode("utf-8")


def sign_approval_token(token: SignedApprovalToken, channel_secret: str) -> SignedApprovalToken:
    sig = hmac.new(channel_secret.encode("utf-8"), _approval_bytes(token), hashlib.sha256).hexdigest()
    return token.model_copy(update={"signature_hex": sig})


class MultiChannelApprovalRouter:
    """Verifies channel-specific HMAC signatures and enforces Blackboard-persisted nonce replay protection."""

    def __init__(
        self,
        checkpoint_manager: CheckpointManager,
        *,
        channel_secrets: dict[str, str],
    ) -> None:
        self._cp = checkpoint_manager
        self._secrets = dict(channel_secrets)

    def process_approval(self, token: SignedApprovalToken) -> CheckpointRecord:
        if token.channel not in self._secrets:
            raise CheckpointError(f"Unregistered approval channel: {token.channel!r}")
        if not token.nonce or not token.nonce.strip():
            raise CheckpointError("Approval nonce must be non-empty")
        self._cp.verify_mission_key(self._secrets[token.channel])
        if self._cp.has_used_nonce(token.nonce):
            raise CheckpointError(f"Replay detected: nonce {token.nonce!r} already used")

        expected = hmac.new(
            self._secrets[token.channel].encode("utf-8"),
            _approval_bytes(token),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(token.signature_hex, expected):
            raise CheckpointError("Invalid approval token signature")

        return self._cp.resolve_checkpoint(
            checkpoint_id=token.checkpoint_id,
            action=token.action,
            actor=f"{token.channel}:{token.actor}",
            note=token.note,
            nonce=token.nonce,
            signed_verified=True,
            approval_signature=token.signature_hex,
            approval_channel=token.channel,
        )
