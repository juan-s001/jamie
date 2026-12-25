"""Phase 2 Blue Team Agent: Detection-as-Code authoring and corpus verification."""

from __future__ import annotations

from jamie.agents.phase1 import BaseSpecialistAgent
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType
from jamie.oracles.detection import DetectionOracle, DetectionOracleResult, DetectionRule, TelemetryEvent
from jamie.policy.gateway import PolicyEngine


class BlueTeamAgent(BaseSpecialistAgent):
    """Validates detection rules against versioned benign + alert-expected telemetry corpora."""

    def __init__(
        self,
        *,
        mission_id: str,
        blackboard: Blackboard,
        policy: PolicyEngine,
        oracle_secret: bytes | None = None,
    ) -> None:
        super().__init__(
            agent_id="blue_team",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=False,
        )
        self._oracle = DetectionOracle()
        self._oracle_secret = oracle_secret

    def validate_detection_rule(
        self,
        *,
        rule: DetectionRule,
        corpus: list[TelemetryEvent],
        finding_id: str | None = None,
    ) -> DetectionOracleResult:
        from jamie.core.blackboard import compute_oracle_mac

        self._authorize("detection.replay_rule", finding_id=finding_id)
        result = self._oracle.evaluate(rule, corpus)
        ev_type = EventType.ORACLE_PASSED if result.passed else EventType.ORACLE_FAILED
        payload = {"kind": "detection_rule", "requested_by": self.agent_id, **result.model_dump(mode="json")}
        mac = (
            compute_oracle_mac(
                self._oracle_secret,
                mission_id=self.mission_id,
                finding_id=finding_id,
                actor="oracle.detection",
                event_type=ev_type,
                payload=payload,
            )
            if self._oracle_secret is not None
            else None
        )
        self._bb.append_event(
            mission_id=self.mission_id,
            actor="oracle.detection",
            event_type=ev_type,
            payload=payload,
            finding_id=finding_id,
            writer_mac=mac,
        )
        return result
