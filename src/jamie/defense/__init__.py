"""Tier 3 Active Defense controller with mandatory CP-5, signed playbooks, corroboration, and TTL rollback."""

from jamie.defense.active import (
    ActiveDefenseController,
    ActiveDefenseError,
    ActiveDefenseExecution,
    SignedPlaybook,
    TelemetrySignal,
    sign_playbook,
    verify_playbook,
)

__all__ = [
    "ActiveDefenseController",
    "ActiveDefenseError",
    "ActiveDefenseExecution",
    "SignedPlaybook",
    "TelemetrySignal",
    "sign_playbook",
    "verify_playbook",
]
