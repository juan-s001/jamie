"""Phase 2 Security Systems Engineer: STRIDE threat models, ADRs, IaC checks, CP-1 & CP-3."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.phase1 import BaseSpecialistAgent
from jamie.checkpoints.manager import CheckpointManager, CheckpointRecord
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointId, EventType, StrictModel
from jamie.oracles.iac import IaCOracle, IaCOracleResult
from jamie.policy.gateway import PolicyEngine

STRIDE_CATEGORIES: tuple[str, ...] = (
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
)


class StrideThreat(StrictModel):
    category: str
    component: str
    description: str
    mitigation: str


class ArchitectureDecisionRecord(StrictModel):
    adr_id: str
    title: str
    context: str
    decision: str
    consequences: list[str]
    breaking_change: bool = False


class SecuritySystemsEngineerAgent(BaseSpecialistAgent):
    """Produces STRIDE threat models, ADRs, IaC evaluations, and raises CP-1 / CP-3 checkpoints."""

    def __init__(
        self,
        *,
        mission_id: str,
        blackboard: Blackboard,
        policy: PolicyEngine,
        oracle_secret: bytes | None = None,
    ) -> None:
        super().__init__(
            agent_id="security_systems_engineer",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=False,
        )
        self._oracle_secret = oracle_secret

    def build_stride_model(self, *, component: str, exposed_endpoints: list[str]) -> list[StrideThreat]:
        self._authorize("repo.read_file")
        threats = [
            StrideThreat(
                category="Spoofing",
                component=component,
                description=f"Unauthenticated callers targeting {', '.join(exposed_endpoints) or component}.",
                mitigation="Enforce authenticated session/token verification on every protected route.",
            ),
            StrideThreat(
                category="Tampering",
                component=component,
                description="Unauthorized modification of persistent state or configuration.",
                mitigation="Validate inputs strictly and enforce hash-chained audit logging.",
            ),
            StrideThreat(
                category="Information Disclosure",
                component=component,
                description="Cross-tenant data exposure or secret leakage in logs/responses.",
                mitigation="Enforce owner-scoped authorization checks and irreversible output redaction.",
            ),
            StrideThreat(
                category="Elevation of Privilege",
                component=component,
                description="Container or role boundary bypass.",
                mitigation="Run non-root with --cap-drop ALL and strict per-role tool allowlists.",
            ),
        ]
        self._bb.append_event(
            mission_id=self.mission_id,
            actor=self.agent_id,
            event_type=EventType.REMEDIATION_SPEC_CREATED,
            payload={"kind": "stride_model", "component": component, "threats": [t.model_dump() for t in threats]},
        )
        return threats

    def propose_adr(
        self,
        *,
        adr: ArchitectureDecisionRecord,
        checkpoint_manager: CheckpointManager,
        finding_id: str | None = None,
    ) -> CheckpointRecord | None:
        """Record an ADR and raise CP-3 if it introduces a breaking change or architectural tradeoff."""
        self._authorize("blackboard.read", finding_id=finding_id)
        self._bb.append_event(
            mission_id=self.mission_id,
            actor=self.agent_id,
            event_type=EventType.REMEDIATION_SPEC_CREATED,
            payload={"kind": "adr", **adr.model_dump(mode="json")},
            finding_id=finding_id,
        )
        if adr.breaking_change:
            return checkpoint_manager.raise_checkpoint(
                checkpoint_type=CheckpointId.CP_3,
                summary=f"ADR {adr.adr_id} ({adr.title}) requires architectural tradeoff approval.",
                finding_id=finding_id,
                actor=self.agent_id,
            )
        return None

    def request_scope_confirmation(
        self,
        *,
        checkpoint_manager: CheckpointManager,
        summary: str,
    ) -> CheckpointRecord:
        """Raise CP-1 human checkpoint for mission scope / architecture confirmation."""
        self._authorize("blackboard.read")
        return checkpoint_manager.raise_checkpoint(
            checkpoint_type=CheckpointId.CP_1,
            summary=summary,
            actor=self.agent_id,
        )

    def evaluate_iac(self, repo_root: Path) -> IaCOracleResult:
        from jamie.core.blackboard import compute_oracle_mac

        self._authorize("scanner.iac_policy")
        res = IaCOracle().scan_directory(repo_root)
        ev_type = EventType.ORACLE_PASSED if res.passed else EventType.ORACLE_FAILED
        payload = {"kind": "iac_scan", "requested_by": self.agent_id, **res.model_dump(mode="json")}
        mac = (
            compute_oracle_mac(
                self._oracle_secret,
                mission_id=self.mission_id,
                finding_id=None,
                actor="oracle.iac",
                event_type=ev_type,
                payload=payload,
            )
            if self._oracle_secret is not None
            else None
        )
        self._bb.append_event(
            mission_id=self.mission_id,
            actor="oracle.iac",
            event_type=ev_type,
            payload=payload,
            writer_mac=mac,
        )
        return res
