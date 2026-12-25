"""Phase 2 Blue Team Agent: Detection-as-Code authoring and corpus verification."""

from __future__ import annotations

from jamie.agents.phase1 import BaseSpecialistAgent
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType
from jamie.oracles.detection import DetectionOracle, DetectionOracleResult, DetectionRule, TelemetryEvent
from jamie.policy.gateway import PolicyEngine


class BlueTeamAgent(BaseSpecialistAgent):
    """Validates detection rules against versioned benign + alert-expected telemetry corpora."""

    def __init__(self, *, mission_id: str, blackboard: Blackboard, policy: PolicyEngine) -> None:
        super().__init__(
            agent_id="blue_team",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=False,
        )
        self._oracle = DetectionOracle()

    def validate_detection_rule(
        self,
        *,
        rule: DetectionRule,
        corpus: list[TelemetryEvent],
        finding_id: str | None = None,
    ) -> DetectionOracleResult:
        self._authorize("detection.replay_rule", finding_id=finding_id)
        result = self._oracle.evaluate(rule, corpus)
        self._bb.append_event(
            mission_id=self.mission_id,
            actor="oracle.detection",
            event_type=EventType.ORACLE_PASSED if result.passed else EventType.ORACLE_FAILED,
            payload={"kind": "detection_rule", "requested_by": self.agent_id, **result.model_dump(mode="json")},
            finding_id=finding_id,
        )
        return result
