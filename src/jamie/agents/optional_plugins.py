"""Opt-in Phase 3 advisory plugins: ForensicsAnalystAgent and ComplianceAnalystAgent."""

from __future__ import annotations

from jamie.agents.phase1 import BaseSpecialistAgent
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType, StrictModel
from jamie.policy.gateway import PolicyEngine

_CWE_CONTROL_MAP: dict[str, list[str]] = {
    "CWE-862": ["OWASP-A01:2021", "NIST-AC-3", "SOC2-CC6.1"],
    "CWE-89": ["OWASP-A03:2021", "NIST-SI-10", "SOC2-CC6.6"],
    "CWE-78": ["OWASP-A03:2021", "NIST-SI-10", "SOC2-CC6.6"],
    "CWE-79": ["OWASP-A03:2021", "NIST-SI-10", "SOC2-CC6.6"],
    "CWE-918": ["OWASP-A10:2021", "NIST-SC-7", "SOC2-CC6.6"],
}


class TimelineEntry(StrictModel):
    seq: int
    ts_utc: str
    actor: str
    event_type: str
    finding_id: str | None = None


class ForensicsTimeline(StrictModel):
    mission_id: str
    chain_verified_events: int
    entries: list[TimelineEntry]


class ComplianceMapping(StrictModel):
    finding_id: str
    cwe: str
    controls: list[str]


class ForensicsAnalystAgent(BaseSpecialistAgent):
    """Opt-in read-only forensics analyst reconstructing hash-verified incident timelines."""

    def __init__(self, *, mission_id: str, blackboard: Blackboard, policy: PolicyEngine) -> None:
        super().__init__(
            agent_id="forensics_analyst",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=True,
        )

    def reconstruct_timeline(self, *, finding_id: str | None = None) -> ForensicsTimeline:
        self._authorize("blackboard.read", finding_id=finding_id)
        verified_count = self._bb.verify_chain()
        events = self._bb.list_events(mission_id=self.mission_id, finding_id=finding_id)
        entries = [
            TimelineEntry(
                seq=e.seq,
                ts_utc=e.ts_utc,
                actor=e.actor,
                event_type=e.event_type.value,
                finding_id=e.finding_id,
            )
            for e in events
        ]
        return ForensicsTimeline(
            mission_id=self.mission_id,
            chain_verified_events=verified_count,
            entries=entries,
        )


class ComplianceAnalystAgent(BaseSpecialistAgent):
    """Opt-in read-only compliance analyst mapping findings to OWASP/NIST/SOC2 controls."""

    def __init__(self, *, mission_id: str, blackboard: Blackboard, policy: PolicyEngine) -> None:
        super().__init__(
            agent_id="compliance_analyst",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=True,
        )

    def map_mission_controls(self) -> list[ComplianceMapping]:
        self._authorize("blackboard.read")
        events = self._bb.list_events(mission_id=self.mission_id)
        mappings: list[ComplianceMapping] = []
        seen: set[str] = set()
        for ev in events:
            if ev.event_type == EventType.CANDIDATE_CREATED and ev.finding_id and ev.finding_id not in seen:
                seen.add(ev.finding_id)
                cwe = str(ev.payload.get("cwe", "CWE-200"))
                controls = _CWE_CONTROL_MAP.get(cwe, ["NIST-RA-5", "SOC2-CC7.1"])
                mappings.append(ComplianceMapping(finding_id=ev.finding_id, cwe=cwe, controls=controls))
        return mappings
