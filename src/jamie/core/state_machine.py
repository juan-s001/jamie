"""Pure deterministic Mission & Finding state machines (zero LLM calls)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from jamie.core.blackboard import Blackboard
from jamie.core.schemas import (
    Candidate,
    CheckpointAction,
    EventRecord,
    EventType,
    FindingState,
    MissionState,
)


class InvalidTransitionError(ValueError):
    """Raised when a Mission or Finding state transition violates §4.1."""


_MISSION_TRANSITIONS: dict[MissionState, set[MissionState]] = {
    MissionState.CREATED: {MissionState.PREFLIGHT, MissionState.ABORTED},
    MissionState.PREFLIGHT: {MissionState.RUNNING, MissionState.FAILED, MissionState.ABORTED},
    MissionState.RUNNING: {
        MissionState.PAUSED_ON_CHECKPOINT,
        MissionState.COMPLETED,
        MissionState.FAILED,
        MissionState.ABORTED,
    },
    MissionState.PAUSED_ON_CHECKPOINT: {
        MissionState.RUNNING,
        MissionState.ABORTED,
        MissionState.FAILED,
    },
    MissionState.COMPLETED: set(),
    MissionState.FAILED: set(),
    MissionState.ABORTED: set(),
}

_FINDING_TRANSITIONS: dict[FindingState, set[FindingState]] = {
    FindingState.CANDIDATE: {
        FindingState.HYPOTHESIS,
        FindingState.UNVERIFIED_PROPOSAL,
        FindingState.REJECTED,
    },
    FindingState.UNVERIFIED_PROPOSAL: {FindingState.AWAITING_APPROVAL},
    FindingState.HYPOTHESIS: {
        FindingState.WAITING_HUMAN,
        FindingState.VERIFIED,
        FindingState.REJECTED,
        FindingState.NEEDS_HUMAN,
    },
    FindingState.WAITING_HUMAN: {FindingState.HYPOTHESIS, FindingState.ABORTED},
    FindingState.NEEDS_HUMAN: {
        FindingState.VERIFIED,
        FindingState.REJECTED,
        FindingState.ABORTED,
    },
    FindingState.VERIFIED: {
        FindingState.AWAITING_TRADEOFF,
        FindingState.REMEDIATING,
        FindingState.ACCEPTED_RISK,
    },
    FindingState.AWAITING_TRADEOFF: {
        FindingState.REMEDIATING,
        FindingState.ACCEPTED_RISK,
        FindingState.ABORTED,
    },
    FindingState.REMEDIATING: {FindingState.PATCH_CANDIDATE, FindingState.ESCALATED},
    FindingState.PATCH_CANDIDATE: {
        FindingState.REMEDIATING,
        FindingState.REPLAY_BLOCKED,
    },
    FindingState.REPLAY_BLOCKED: {
        FindingState.REMEDIATING,
        FindingState.AWAITING_APPROVAL,
    },
    FindingState.AWAITING_APPROVAL: {
        FindingState.CLOSED,
        FindingState.REMEDIATING,
        FindingState.UNVERIFIED_PROPOSAL,
        FindingState.ACCEPTED_RISK,
        FindingState.ABORTED,
    },
    FindingState.ESCALATED: {
        FindingState.REMEDIATING,
        FindingState.ACCEPTED_RISK,
        FindingState.ABORTED,
    },
    FindingState.CLOSED: set(),
    FindingState.ACCEPTED_RISK: set(),
    FindingState.REJECTED: set(),
    FindingState.ABORTED: set(),
}

TERMINAL_FINDING_STATES: frozenset[FindingState] = frozenset(
    {
        FindingState.CLOSED,
        FindingState.ACCEPTED_RISK,
        FindingState.REJECTED,
        FindingState.ABORTED,
    }
)


@dataclass
class FindingProjection:
    """In-memory projection reconstructed deterministically from Blackboard events."""

    finding_id: str
    state: FindingState = FindingState.CANDIDATE
    version: int = 0
    dedup_key: tuple[str, str, str, str] | None = None
    remediation_retries: int = 0
    reviewer_reworks: int = 0
    tokens_used: int = 0
    base_commit_sha: str | None = None
    artifacts: dict[str, Any] = field(default_factory=dict)


@dataclass
class MissionProjection:
    """Crash-recoverable mission projection rebuilt from SQLite WAL events."""

    mission_id: str
    state: MissionState = MissionState.CREATED
    tier: int = 2
    findings: dict[str, FindingProjection] = field(default_factory=dict)
    dedup_index: dict[tuple[str, str, str, str], str] = field(default_factory=dict)
    cost_usd: float = 0.0


class DeterministicOrchestrator:
    """Zero-LLM state machine enforcing §4.1 transitions, dedup, budgets, and crash recovery."""

    def __init__(
        self,
        blackboard: Blackboard,
        *,
        mission_id: str,
        tier: int = 2,
        max_retries_per_finding: int = 3,
        max_reviewer_reworks: int = 1,
    ) -> None:
        if tier not in (0, 1, 2, 3):
            raise ValueError(f"Unsupported autonomy tier: {tier}")
        self._bb = blackboard
        self._mission_id = mission_id
        self._tier = tier
        self._max_retries = max_retries_per_finding
        self._max_reviewer_reworks = max_reviewer_reworks
        self._mission = MissionProjection(mission_id=mission_id, tier=tier)

    @property
    def mission(self) -> MissionProjection:
        return self._mission

    def initialize_mission(self, payload: dict[str, Any] | None = None) -> EventRecord:
        ev = self._bb.append_event(
            mission_id=self._mission_id,
            actor="orchestrator",
            event_type=EventType.MISSION_CREATED,
            payload={"tier": self._tier, **(payload or {})},
        )
        self._mission.state = MissionState.CREATED
        return ev

    def transition_mission(self, target: MissionState, reason: str = "") -> EventRecord:
        allowed = _MISSION_TRANSITIONS[self._mission.state]
        if target not in allowed:
            raise InvalidTransitionError(
                f"Mission transition {self._mission.state} -> {target} is not allowed"
            )
        ev = self._bb.append_event(
            mission_id=self._mission_id,
            actor="orchestrator",
            event_type=EventType.MISSION_STATE_CHANGED,
            payload={"from": self._mission.state.value, "to": target.value, "reason": reason},
        )
        self._mission.state = target
        return ev

    def register_candidate(self, candidate: Candidate, actor: str = "security_engineer") -> tuple[bool, EventRecord]:
        """Register a Candidate; deduplicates deterministically by canonical dedup_key."""
        if candidate.dedup_key in self._mission.dedup_index:
            existing_id = self._mission.dedup_index[candidate.dedup_key]
            ev = self._bb.append_event(
                mission_id=self._mission_id,
                actor="orchestrator",
                event_type=EventType.CANDIDATE_DEDUPED,
                payload={
                    "duplicate_finding_id": candidate.finding_id,
                    "canonical_finding_id": existing_id,
                    "dedup_key": list(candidate.dedup_key),
                },
            )
            return False, ev

        ev = self._bb.append_event(
            mission_id=self._mission_id,
            actor=actor,
            event_type=EventType.CANDIDATE_CREATED,
            payload=candidate.model_dump(),
            finding_id=candidate.finding_id,
            expected_finding_ver=0,
        )
        proj = FindingProjection(
            finding_id=candidate.finding_id,
            state=FindingState.CANDIDATE,
            version=ev.finding_ver or 1,
            dedup_key=candidate.dedup_key,
        )
        self._mission.findings[candidate.finding_id] = proj
        self._mission.dedup_index[candidate.dedup_key] = candidate.finding_id
        return True, ev

    def _check_finding_guards(
        self,
        finding_id: str,
        proj: FindingProjection,
        target: FindingState,
        *,
        actor: str,
        is_reviewer_rework: bool,
        current_head_sha: str | None,
    ) -> None:
        if target not in _FINDING_TRANSITIONS[proj.state]:
            raise InvalidTransitionError(f"Finding {finding_id}: {proj.state} -> {target} is not allowed")
        if actor != "orchestrator":
            raise InvalidTransitionError(f"State transitions may only be executed by 'orchestrator' (got {actor!r})")
        self._check_tier_guards(proj.state, target)
        self._require_transition_proof(finding_id=finding_id, from_state=proj.state, to_state=target)
        if proj.state == FindingState.REPLAY_BLOCKED and target == FindingState.REMEDIATING:
            if not is_reviewer_rework:
                raise InvalidTransitionError("REPLAY_BLOCKED -> REMEDIATING is reserved for advisory Reviewer rework")
            if proj.reviewer_reworks >= self._max_reviewer_reworks:
                raise InvalidTransitionError(
                    f"Reviewer rework cap ({self._max_reviewer_reworks}) exhausted for {finding_id}"
                )
        is_stale_close = (
            proj.state == FindingState.AWAITING_APPROVAL
            and target == FindingState.CLOSED
            and proj.base_commit_sha is not None
            and current_head_sha is not None
            and proj.base_commit_sha != current_head_sha
        )
        if is_stale_close:
            raise InvalidTransitionError(
                f"Stale PatchCandidate for {finding_id}: base_commit_sha={proj.base_commit_sha} != HEAD={current_head_sha}; rebase and re-verify required"
            )
        reentering = target == FindingState.REMEDIATING and proj.state in (
            FindingState.PATCH_CANDIDATE,
            FindingState.REPLAY_BLOCKED,
            FindingState.AWAITING_APPROVAL,
        )
        if reentering and proj.remediation_retries >= self._max_retries:
            raise InvalidTransitionError(
                f"Remediation retry budget ({self._max_retries}) exhausted for {finding_id}; escalate to CP-6"
            )

    def _check_tier_guards(self, from_state: FindingState, target: FindingState) -> None:
        if from_state == FindingState.CANDIDATE and target == FindingState.HYPOTHESIS and self._tier < 2:
            raise InvalidTransitionError("HYPOTHESIS requires autonomy tier >= 2")
        if from_state == FindingState.CANDIDATE and target == FindingState.UNVERIFIED_PROPOSAL and self._tier != 1:
            raise InvalidTransitionError("UNVERIFIED_PROPOSAL is only valid in Tier 1")
        if from_state == FindingState.AWAITING_APPROVAL and target == FindingState.UNVERIFIED_PROPOSAL and self._tier != 1:
            raise InvalidTransitionError("Tier 1 REQUEST_CHANGES route only valid in Tier 1")
        if from_state == FindingState.AWAITING_APPROVAL and target == FindingState.REMEDIATING and self._tier < 2:
            raise InvalidTransitionError("Tier >= 2 REQUEST_CHANGES route requires tier >= 2")

    def transition_finding(
        self,
        finding_id: str,
        target: FindingState,
        *,
        guard: str,
        reason: str = "",
        actor: str = "orchestrator",
        is_reviewer_rework: bool = False,
        base_commit_sha: str | None = None,
        current_head_sha: str | None = None,
    ) -> EventRecord:
        """Enforce §4.1 transitions, Tier 1/2 guards, Reviewer 1-loop cap, and stale HEAD check."""
        proj = self._mission.findings.get(finding_id)
        if proj is None:
            raise KeyError(f"Unknown finding_id: {finding_id}")

        self._check_finding_guards(
            finding_id,
            proj,
            target,
            actor=actor,
            is_reviewer_rework=is_reviewer_rework,
            current_head_sha=current_head_sha,
        )

        ev = self._bb.append_event(
            mission_id=self._mission_id,
            actor=actor,
            event_type=EventType.FINDING_STATE_CHANGED,
            payload={
                "from": proj.state.value,
                "to": target.value,
                "guard": guard,
                "reason": reason,
                "is_reviewer_rework": is_reviewer_rework,
                "base_commit_sha": base_commit_sha or proj.base_commit_sha,
            },
            finding_id=finding_id,
            expected_finding_ver=proj.version,
        )

        if target == FindingState.REMEDIATING and proj.state in (
            FindingState.PATCH_CANDIDATE,
            FindingState.REPLAY_BLOCKED,
            FindingState.AWAITING_APPROVAL,
        ):
            proj.remediation_retries += 1
        if is_reviewer_rework:
            proj.reviewer_reworks += 1
        if base_commit_sha is not None:
            proj.base_commit_sha = base_commit_sha
        proj.state = target
        proj.version = ev.finding_ver or (proj.version + 1)
        return ev

    def _has_verified_oracle_event(self, finding_id: str) -> bool:
        from jamie.core.blackboard import CANONICAL_ORACLE_ACTORS

        events = self._bb.list_events(mission_id=self._mission_id, finding_id=finding_id)
        return any(
            ev.event_type == EventType.ORACLE_PASSED
            and ev.actor in CANONICAL_ORACLE_ACTORS
            and ev.payload.get("verified") is True
            for ev in events
        )

    def _has_replay_pass_event(self, finding_id: str) -> bool:
        events = self._bb.list_events(mission_id=self._mission_id, finding_id=finding_id)
        return any(
            ev.event_type == EventType.ORACLE_PASSED
            and ev.actor == "oracle.replay"
            and ev.payload.get("patch_holds") is True
            for ev in events
        )

    def _has_human_approval_event(self, finding_id: str) -> bool:
        from jamie.core.blackboard import is_valid_human_actor

        events = self._bb.list_events(mission_id=self._mission_id, finding_id=finding_id)
        return any(
            ev.event_type == EventType.CHECKPOINT_RESOLVED
            and is_valid_human_actor(ev.actor)
            and ev.payload.get("status") == "RESOLVED"
            and ev.payload.get("action") == "APPROVE"
            for ev in events
        )

    def _require_transition_proof(
        self,
        *,
        finding_id: str,
        from_state: FindingState,
        to_state: FindingState,
    ) -> None:
        """Enforce real Blackboard evidence from canonical oracles or verified human actors."""
        if from_state == FindingState.HYPOTHESIS and to_state == FindingState.VERIFIED:
            if not self._has_verified_oracle_event(finding_id):
                raise InvalidTransitionError(
                    f"Cannot transition {finding_id} to VERIFIED without a passing canonical oracle ORACLE_PASSED event"
                )
        elif from_state == FindingState.PATCH_CANDIDATE and to_state == FindingState.REPLAY_BLOCKED:
            if not self._has_replay_pass_event(finding_id):
                raise InvalidTransitionError(
                    f"Cannot transition {finding_id} to REPLAY_BLOCKED without an oracle.replay pass event"
                )
        elif from_state == FindingState.AWAITING_APPROVAL and to_state == FindingState.CLOSED:
            if not self._has_human_approval_event(finding_id):
                raise InvalidTransitionError(
                    f"Cannot transition {finding_id} to CLOSED without a verified human CHECKPOINT_RESOLVED APPROVE event"
                )

    def resolve_checkpoint_action(
        self,
        finding_id: str,
        action: CheckpointAction,
        *,
        actor: str,
        current_head_sha: str | None = None,
    ) -> EventRecord:
        """Deterministically map a HumanDecision action to the next FindingState."""
        proj = self._mission.findings[finding_id]
        state = proj.state

        if state == FindingState.WAITING_HUMAN:
            target = FindingState.HYPOTHESIS if action == CheckpointAction.APPROVE else FindingState.ABORTED
        elif state == FindingState.NEEDS_HUMAN:
            if action == CheckpointAction.APPROVE:
                target = FindingState.VERIFIED
            elif action == CheckpointAction.ABORT:
                target = FindingState.ABORTED
            else:
                target = FindingState.REJECTED
        elif state == FindingState.AWAITING_TRADEOFF:
            if action in (CheckpointAction.APPROVE, CheckpointAction.APPROVE_WITH_GUIDANCE):
                target = FindingState.REMEDIATING
            elif action == CheckpointAction.ACCEPT_RISK:
                target = FindingState.ACCEPTED_RISK
            else:
                target = FindingState.ABORTED
        elif state == FindingState.AWAITING_APPROVAL:
            if action == CheckpointAction.APPROVE:
                target = FindingState.CLOSED
            elif action == CheckpointAction.REQUEST_CHANGES:
                target = FindingState.UNVERIFIED_PROPOSAL if self._tier == 1 else FindingState.REMEDIATING
            elif action == CheckpointAction.ACCEPT_RISK:
                target = FindingState.ACCEPTED_RISK
            else:
                target = FindingState.ABORTED
        elif state == FindingState.ESCALATED:
            if action == CheckpointAction.APPROVE_WITH_GUIDANCE:
                target = FindingState.REMEDIATING
            elif action == CheckpointAction.ACCEPT_RISK:
                target = FindingState.ACCEPTED_RISK
            else:
                target = FindingState.ABORTED
        else:
            raise InvalidTransitionError(f"Finding {finding_id} in state {state} is not awaiting human action")

        cp_ev = self._bb.append_event(
            mission_id=self._mission_id,
            actor=actor,
            event_type=EventType.CHECKPOINT_RESOLVED,
            payload={
                "status": "RESOLVED",
                "action": action.value,
                "actor": actor,
                "state": state.value,
            },
            finding_id=finding_id,
            expected_finding_ver=proj.version,
        )
        proj.version = cp_ev.finding_ver or (proj.version + 1)

        return self.transition_finding(
            finding_id,
            target,
            guard="H",
            reason=f"human_action:{action.value}:{actor}",
            actor="orchestrator",
            current_head_sha=current_head_sha,
        )

    @classmethod
    def resume_from_blackboard(
        cls,
        blackboard: Blackboard,
        mission_id: str,
        *,
        max_retries_per_finding: int = 3,
        max_reviewer_reworks: int = 1,
    ) -> DeterministicOrchestrator:
        """Crash-safe resume: verifies hash chain, reclaims expired leases, and replays events."""
        blackboard.verify_chain()
        blackboard.reclaim_expired_leases()
        events = blackboard.list_events(mission_id=mission_id)
        if not events:
            raise KeyError(f"No events found for mission_id={mission_id!r}")

        tier = 2
        for ev in events:
            if ev.event_type == EventType.MISSION_CREATED:
                tier = int(ev.payload.get("tier", 2))
                break

        orch = cls(
            blackboard,
            mission_id=mission_id,
            tier=tier,
            max_retries_per_finding=max_retries_per_finding,
            max_reviewer_reworks=max_reviewer_reworks,
        )
        for ev in events:
            orch._apply_event(ev)
        return orch

    def _apply_event(self, ev: EventRecord) -> None:
        if ev.event_type == EventType.MISSION_CREATED:
            self._mission.state = MissionState.CREATED
        elif ev.event_type == EventType.MISSION_STATE_CHANGED:
            self._mission.state = MissionState(ev.payload["to"])
        elif ev.event_type == EventType.CANDIDATE_CREATED and ev.finding_id is not None:
            cand = Candidate.model_validate(ev.payload)
            self._mission.findings[ev.finding_id] = FindingProjection(
                finding_id=ev.finding_id,
                state=FindingState.CANDIDATE,
                version=ev.finding_ver or 1,
                dedup_key=cand.dedup_key,
            )
            self._mission.dedup_index[cand.dedup_key] = ev.finding_id
        elif ev.event_type == EventType.FINDING_STATE_CHANGED and ev.finding_id is not None:
            proj = self._mission.findings[ev.finding_id]
            prev_state = FindingState(ev.payload["from"])
            next_state = FindingState(ev.payload["to"])
            if next_state == FindingState.REMEDIATING and prev_state in (
                FindingState.PATCH_CANDIDATE,
                FindingState.REPLAY_BLOCKED,
                FindingState.AWAITING_APPROVAL,
            ):
                proj.remediation_retries += 1
            if ev.payload.get("is_reviewer_rework"):
                proj.reviewer_reworks += 1
            if ev.payload.get("base_commit_sha"):
                proj.base_commit_sha = str(ev.payload["base_commit_sha"])
            proj.state = next_state
            proj.version = ev.finding_ver or (proj.version + 1)
        elif ev.event_type == EventType.LLM_CALL_LOGGED:
            self._mission.cost_usd += float(ev.payload.get("cost_usd", 0.0))
            if ev.finding_id and ev.finding_id in self._mission.findings:
                self._mission.findings[ev.finding_id].tokens_used += int(ev.payload.get("total_tokens", 0))

        if (
            ev.finding_id is not None
            and ev.finding_ver is not None
            and ev.finding_id in self._mission.findings
        ):
            proj = self._mission.findings[ev.finding_id]
            proj.version = max(proj.version, ev.finding_ver)
