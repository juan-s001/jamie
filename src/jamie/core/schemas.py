"""Canonical Pydantic v2 schemas and closed enums for Jamie's Blackboard."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utc_now_iso() -> str:
    """Return an RFC 3339 UTC timestamp with Z suffix."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_posix_path(raw_path: str) -> str:
    """Normalize a repository-relative path to POSIX form across Windows/macOS/Linux."""
    cleaned = raw_path.replace("\\", "/").strip()
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    pure = PurePosixPath(cleaned)
    if pure.is_absolute() or ".." in pure.parts:
        raise ValueError(f"Repository path must be relative without '..': {raw_path!r}")
    return pure.as_posix()


class MissionState(StrEnum):
    CREATED = "CREATED"
    PREFLIGHT = "PREFLIGHT"
    RUNNING = "RUNNING"
    PAUSED_ON_CHECKPOINT = "PAUSED_ON_CHECKPOINT"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    ABORTED = "ABORTED"


class FindingState(StrEnum):
    CANDIDATE = "CANDIDATE"
    UNVERIFIED_PROPOSAL = "UNVERIFIED_PROPOSAL"
    HYPOTHESIS = "HYPOTHESIS"
    WAITING_HUMAN = "WAITING_HUMAN"
    NEEDS_HUMAN = "NEEDS_HUMAN"
    VERIFIED = "VERIFIED"
    AWAITING_TRADEOFF = "AWAITING_TRADEOFF"
    REMEDIATING = "REMEDIATING"
    PATCH_CANDIDATE = "PATCH_CANDIDATE"
    REPLAY_BLOCKED = "REPLAY_BLOCKED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    ESCALATED = "ESCALATED"
    CLOSED = "CLOSED"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    REJECTED = "REJECTED"
    ABORTED = "ABORTED"


class OraclePredicate(StrEnum):
    OOB_CANARY = "oob_canary"
    CANARY_ROW = "canary_row"
    CANARY_FILE = "canary_file"
    CROSS_IDENTITY_DIFFERENTIAL = "cross_identity_differential"
    PRIVILEGED_MARKER = "privileged_marker"
    CRASH_SIGNAL = "crash_signal"


class CheckpointId(StrEnum):
    CP_1 = "CP-1"
    CP_2 = "CP-2"
    CP_3 = "CP-3"
    CP_4 = "CP-4"
    CP_5 = "CP-5"
    CP_6 = "CP-6"


class CheckpointAction(StrEnum):
    APPROVE = "APPROVE"
    APPROVE_WITH_GUIDANCE = "APPROVE_WITH_GUIDANCE"
    REQUEST_CHANGES = "REQUEST_CHANGES"
    ACCEPT_RISK = "ACCEPT_RISK"
    ABORT = "ABORT"


class EventType(StrEnum):
    MISSION_CREATED = "MISSION_CREATED"
    MISSION_STATE_CHANGED = "MISSION_STATE_CHANGED"
    CANDIDATE_CREATED = "CANDIDATE_CREATED"
    CANDIDATE_DEDUPED = "CANDIDATE_DEDUPED"
    HYPOTHESIS_CREATED = "HYPOTHESIS_CREATED"
    EXPLOIT_ATTEMPT_RECORDED = "EXPLOIT_ATTEMPT_RECORDED"
    NEGATIVE_FACT_RECORDED = "NEGATIVE_FACT_RECORDED"
    ORACLE_PASSED = "ORACLE_PASSED"
    ORACLE_FAILED = "ORACLE_FAILED"
    REMEDIATION_SPEC_CREATED = "REMEDIATION_SPEC_CREATED"
    TEST_SUITE_PATCH_CREATED = "TEST_SUITE_PATCH_CREATED"
    PATCH_CANDIDATE_CREATED = "PATCH_CANDIDATE_CREATED"
    REVIEW_NOTE_RECORDED = "REVIEW_NOTE_RECORDED"
    CHECKPOINT_RAISED = "CHECKPOINT_RAISED"
    CHECKPOINT_RESOLVED = "CHECKPOINT_RESOLVED"
    FINDING_STATE_CHANGED = "FINDING_STATE_CHANGED"
    VAULT_ACCESS_LOGGED = "VAULT_ACCESS_LOGGED"
    LLM_CALL_LOGGED = "LLM_CALL_LOGGED"
    TOOL_CALL_LOGGED = "TOOL_CALL_LOGGED"
    POLICY_VIOLATION_BLOCKED = "POLICY_VIOLATION_BLOCKED"
    ACTIVE_DEFENSE_APPLIED = "ACTIVE_DEFENSE_APPLIED"
    ACTIVE_DEFENSE_ROLLED_BACK = "ACTIVE_DEFENSE_ROLLED_BACK"


class StrictModel(BaseModel):
    """Base model that rejects unknown fields to prevent injection smuggling."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class FlakePolicy(StrictModel):
    runs: int = Field(default=3, ge=1, le=10)
    min_pass: int = Field(default=3, ge=1, le=10)

    @field_validator("min_pass")
    @classmethod
    def _min_pass_not_gt_runs(cls, value: int, info: Any) -> int:
        runs = info.data.get("runs", 3)
        if value > runs:
            raise ValueError("min_pass cannot exceed runs")
        return value


class OracleContract(StrictModel):
    predicate: OraclePredicate
    params: dict[str, Any] = Field(default_factory=dict)
    evidence_required: list[str] = Field(default_factory=lambda: ["request_trace"])
    flake_policy: FlakePolicy = Field(default_factory=FlakePolicy)
    timeout_s: int = Field(default=60, ge=5, le=600)


class Candidate(StrictModel):
    finding_id: str = Field(min_length=1, max_length=128)
    asset_id: str = Field(min_length=1, max_length=256)
    sink_symbol: str = Field(min_length=1, max_length=256)
    file_path: str = Field(min_length=1, max_length=512)
    cwe: str = Field(pattern=r"^CWE-\d+$")
    title: str = Field(min_length=1, max_length=256)
    source_tool: str = Field(min_length=1, max_length=64)
    line_number: int = Field(default=1, ge=1)
    function_name: str = Field(default="", max_length=256)
    severity: str = Field(default="medium", pattern=r"^(critical|high|medium|low|info)$")
    summary: str = Field(default="", max_length=4000)

    @field_validator("file_path")
    @classmethod
    def _norm_file_path(cls, value: str) -> str:
        return normalize_posix_path(value)

    @property
    def dedup_key(self) -> tuple[str, str, str, str]:
        return (self.asset_id, self.sink_symbol, self.file_path, self.cwe)


class Hypothesis(StrictModel):
    finding_id: str = Field(min_length=1, max_length=128)
    endpoint: str = Field(min_length=1, max_length=512)
    http_method: str = Field(default="GET", pattern=r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$")
    attack_plan: str = Field(min_length=1, max_length=4000)
    oracle_contract: OracleContract
    mutates_state: bool = False


class ExploitAttempt(StrictModel):
    finding_id: str
    attempt_num: int = Field(ge=1)
    payload_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    passed: bool
    evidence_artifact_ids: list[str] = Field(default_factory=list)
    summary: str = Field(default="", max_length=2000)


class NegativeFact(StrictModel):
    asset_id: str
    endpoint: str
    cwe: str = Field(pattern=r"^CWE-\d+$")
    payload_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    reason: str = Field(max_length=1000)


class VerifiedFinding(StrictModel):
    finding_id: str
    predicate: OraclePredicate
    runs_passed: int = Field(ge=1)
    runs_total: int = Field(ge=1)
    evidence_artifact_ids: list[str] = Field(default_factory=list)


class RemediationSpec(StrictModel):
    finding_id: str
    root_cause: str = Field(min_length=1, max_length=4000)
    fix_strategy: str = Field(min_length=1, max_length=4000)
    breaking_change: bool = False
    requires_config_edit: bool = False
    target_files: list[str] = Field(default_factory=list)

    @field_validator("target_files")
    @classmethod
    def _norm_targets(cls, values: list[str]) -> list[str]:
        return [normalize_posix_path(v) for v in values]


class TestSuitePatch(StrictModel):
    finding_id: str
    files_modified: list[str]
    diff_artifact_id: str = Field(pattern=r"^[a-f0-9]{64}$")

    @field_validator("files_modified")
    @classmethod
    def _norm_files(cls, values: list[str]) -> list[str]:
        return [normalize_posix_path(v) for v in values]


class PatchCandidate(StrictModel):
    finding_id: str
    base_commit_sha: str = Field(pattern=r"^[a-f0-9]{40,64}$")
    files_modified: list[str]
    diff_artifact_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    summary: str = Field(default="", max_length=2000)

    @field_validator("files_modified")
    @classmethod
    def _norm_files(cls, values: list[str]) -> list[str]:
        return [normalize_posix_path(v) for v in values]


class ReviewNote(StrictModel):
    finding_id: str
    concurs: bool
    advisory_only: bool = True
    comments: list[str] = Field(default_factory=list)


class CheckpointRequest(StrictModel):
    checkpoint_id: str = Field(min_length=1, max_length=128)
    gate: CheckpointId
    mission_id: str
    finding_id: str | None = None
    brief: str = Field(min_length=1, max_length=8000)
    expires_at_utc: str


class HumanDecision(StrictModel):
    checkpoint_id: str
    actor: str = Field(min_length=1, max_length=128)
    action: CheckpointAction
    guidance: str = Field(default="", max_length=4000)
    rationale: str = Field(default="", max_length=4000)
    ts_utc: str = Field(default_factory=utc_now_iso)


class EventRecord(StrictModel):
    seq: int
    event_id: str
    mission_id: str
    finding_id: str | None
    finding_ver: int | None
    actor: str
    event_type: EventType
    payload: dict[str, Any]
    ts_utc: str
    prev_hash: str
    entry_hash: str
