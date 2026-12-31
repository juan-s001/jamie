"""Phase 2 Quality Engineer Agent enforcing code quality gates on patched files."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.phase1 import BaseSpecialistAgent
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType
from jamie.oracles.quality import QualityGateOracle, QualityGateReport
from jamie.policy.gateway import PolicyEngine


class QualityEngineerAgent(BaseSpecialistAgent):
    """Runs deterministic QualityGateOracle checks under PolicyEngine."""

    def __init__(
        self,
        *,
        mission_id: str,
        blackboard: Blackboard,
        policy: PolicyEngine,
        oracle_secret: bytes | None = None,
    ) -> None:
        super().__init__(
            agent_id="quality_engineer",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=False,
        )
        self._oracle = QualityGateOracle()
        self._oracle_secret = oracle_secret

    def run_quality_gates(
        self,
        *,
        files: list[Path],
        finding_id: str | None = None,
        max_complexity: int = 12,
        base_dir: Path | None = None,
    ) -> QualityGateReport:
        from jamie.core.blackboard import compute_oracle_mac

        self._authorize("quality.run_gates", finding_id=finding_id)
        report = self._oracle.evaluate_files(files, max_complexity=max_complexity, base_dir=base_dir)
        ev_type = EventType.ORACLE_PASSED if report.passed else EventType.ORACLE_FAILED
        payload = {"kind": "quality_gate", "requested_by": self.agent_id, **report.model_dump(mode="json")}
        mac = (
            compute_oracle_mac(
                self._oracle_secret,
                mission_id=self.mission_id,
                finding_id=finding_id,
                actor="oracle.quality",
                event_type=ev_type,
                payload=payload,
            )
            if self._oracle_secret is not None
            else None
        )
        self._bb.append_event(
            mission_id=self.mission_id,
            actor="oracle.quality",
            event_type=ev_type,
            payload=payload,
            finding_id=finding_id,
            writer_mac=mac,
        )
        return report
