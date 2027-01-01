"""Phase 1 specialist agents with policy-enforced tool access and advisory-only separation."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from jamie.agents.ast_routes import RouteInventoryItem, discover_python_routes
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import Candidate, EventType, ReviewNote, StrictModel
from jamie.oracles.predicates import PredicateVerdict
from jamie.oracles.runner import VerificationOracle
from jamie.policy.gateway import PolicyEngine


class AdvisoryStatusBrief(StrictModel):
    mission_id: str
    total_events: int
    open_findings: int
    recommendation: str


class BaseSpecialistAgent:
    """Common base enforcing PolicyEngine tool authorization for every specialist."""

    def __init__(
        self,
        *,
        agent_id: str,
        mission_id: str,
        blackboard: Blackboard,
        policy: PolicyEngine,
        advisory_only: bool = False,
    ) -> None:
        self.agent_id = agent_id
        self.mission_id = mission_id
        self._bb = blackboard
        self._policy = policy
        self.advisory_only = advisory_only

    def _authorize(self, tool_name: str, *, target_url: str | None = None, finding_id: str | None = None) -> None:
        self._policy.authorize_tool_call(
            agent_role=self.agent_id,
            tool_name=tool_name,
            target_url=target_url,
            finding_id=finding_id,
        )


class SecurityEngineerAgent(BaseSpecialistAgent):
    """Static analysis & route-inventory candidate producer."""

    def __init__(self, *, mission_id: str, blackboard: Blackboard, policy: PolicyEngine) -> None:
        super().__init__(
            agent_id="security_engineer",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=False,
        )

    _PUBLIC_ROUTE_PATHS: frozenset[str] = frozenset(
        {
            "/",
            "/health",
            "/healthz",
            "/ready",
            "/readyz",
            "/livez",
            "/metrics",
            "/login",
            "/signin",
            "/logout",
            "/register",
            "/signup",
            "/docs",
            "/redoc",
            "/openapi.json",
            "/favicon.ico",
        }
    )
    _PUBLIC_ROUTE_PREFIXES: tuple[str, ...] = ("/public/", "/static/", "/assets/")

    def _is_public_route(self, route_path: str) -> bool:
        normalized = route_path.strip().lower()
        return normalized in self._PUBLIC_ROUTE_PATHS or normalized.startswith(self._PUBLIC_ROUTE_PREFIXES)

    def scan_unauthenticated_routes(self, repo_root: Path, *, asset_id: str = "local-repo") -> list[Candidate]:
        self._authorize("repo.search")
        routes: list[RouteInventoryItem] = discover_python_routes(repo_root)
        candidates: list[Candidate] = []
        for route in routes:
            if not route.has_auth_decorator and not self._is_public_route(route.route_path):
                cand = Candidate(
                    finding_id=f"cand-{uuid.uuid4().hex[:8]}",
                    asset_id=asset_id,
                    sink_symbol=route.function_name,
                    file_path=route.file_path,
                    cwe="CWE-862",
                    title=f"Missing auth decorator on route {route.route_path}",
                    source_tool="ast_routes",
                    line_number=route.line_start,
                    severity="medium",
                    summary=f"Handler `{route.function_name}` exposes `{route.route_path}` without an auth decorator.",
                )
                self._bb.append_event(
                    mission_id=self.mission_id,
                    actor=self.agent_id,
                    event_type=EventType.CANDIDATE_CREATED,
                    payload=cand.model_dump(mode="json"),
                    finding_id=cand.finding_id,
                )
                candidates.append(cand)
        return candidates

    def scan_repository(
        self,
        repo_root: Path,
        *,
        asset_id: str = "local-repo",
        sast_backend: str = "builtin",
    ) -> list[Candidate]:
        """Run both AST route/authz inventory and SAST checks (builtin AST or PurpleGuard adapter)."""
        from jamie.adapters.purpleguard import PurpleGuardAdapter
        from jamie.agents.ast_sast import scan_python_ast_sast

        candidates = self.scan_unauthenticated_routes(repo_root, asset_id=asset_id)
        if sast_backend == "purpleguard":
            static_findings, _used = PurpleGuardAdapter().scan_with_fallback(repo_root)
        else:
            static_findings = scan_python_ast_sast(repo_root)
        for sf in static_findings:
            cand = Candidate(
                finding_id=f"cand-{uuid.uuid4().hex[:8]}",
                asset_id=asset_id,
                sink_symbol=sf.sink_symbol,
                file_path=sf.file_path,
                cwe=sf.cwe,
                title=sf.title,
                source_tool="purpleguard" if sast_backend == "purpleguard" else "ast_sast",
                line_number=sf.line_number,
                function_name=sf.function_name,
                severity=sf.severity,
                summary=sf.summary,
            )
            self._bb.append_event(
                mission_id=self.mission_id,
                actor=self.agent_id,
                event_type=EventType.CANDIDATE_CREATED,
                payload=cand.model_dump(mode="json"),
                finding_id=cand.finding_id,
            )
            candidates.append(cand)
        return candidates


class VerifierAgent(BaseSpecialistAgent):
    """Records oracle verification results for candidates via PolicyEngine + VerificationOracle."""

    def __init__(
        self,
        *,
        mission_id: str,
        blackboard: Blackboard,
        policy: PolicyEngine,
        oracle: VerificationOracle,
    ) -> None:
        super().__init__(
            agent_id="pen_tester",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=False,
        )
        self._oracle = oracle

    def verify_finding(
        self,
        *,
        finding_id: str,
        target_url: str,
        verdict: PredicateVerdict,
        raw_evidence: str,
    ) -> PredicateVerdict:
        self._authorize("gateway.http_request", target_url=target_url, finding_id=finding_id)
        return self._oracle.record_verdict(
            finding_id=finding_id,
            verdict=verdict,
            raw_evidence=raw_evidence,
        )


class SweAgent(BaseSpecialistAgent):
    """Produces scoped patch candidates in an isolated worktree."""

    def __init__(self, *, mission_id: str, blackboard: Blackboard, policy: PolicyEngine) -> None:
        super().__init__(
            agent_id="swe_agent",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=False,
        )

    def record_patch_candidate(
        self,
        *,
        finding_id: str,
        diff_summary: str,
        touched_files: list[str] | None = None,
        worktree_path: Path | None = None,
        allow_config_edit: bool = False,
    ) -> list[str]:
        self._authorize("worktree.apply_patch", finding_id=finding_id)
        from jamie.core.worktree import git_changed_files, validate_patch_candidate_paths

        actual_files = git_changed_files(worktree_path) if worktree_path is not None else list(touched_files or [])
        validated = validate_patch_candidate_paths(actual_files, allow_config_edit=allow_config_edit)
        self._bb.append_event(
            mission_id=self.mission_id,
            actor=self.agent_id,
            event_type=EventType.PATCH_CANDIDATE_CREATED,
            payload={"diff_summary": diff_summary, "touched_files": validated},
            finding_id=finding_id,
        )
        return validated


class TestEngineerAgent(BaseSpecialistAgent):
    """Records regression test patches for verified findings."""

    __test__ = False

    def __init__(self, *, mission_id: str, blackboard: Blackboard, policy: PolicyEngine) -> None:
        super().__init__(
            agent_id="test_engineer",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=False,
        )

    def record_test_patch(
        self,
        *,
        finding_id: str,
        test_files: list[str] | None = None,
        summary: str,
        worktree_path: Path | None = None,
    ) -> list[str]:
        self._authorize("worktree.write_test", finding_id=finding_id)
        from jamie.core.worktree import git_changed_files, validate_test_suite_paths

        actual_files = git_changed_files(worktree_path) if worktree_path is not None else list(test_files or [])
        validated = validate_test_suite_paths(actual_files)
        self._bb.append_event(
            mission_id=self.mission_id,
            actor=self.agent_id,
            event_type=EventType.TEST_SUITE_PATCH_CREATED,
            payload={"test_files": validated, "summary": summary},
            finding_id=finding_id,
        )
        return validated


class AdvisoryReviewerAgent(BaseSpecialistAgent):
    """Read-only advisory reviewer; emits ReviewNote events and never mutates state transitions."""

    def __init__(self, *, mission_id: str, blackboard: Blackboard, policy: PolicyEngine) -> None:
        super().__init__(
            agent_id="reviewer_engineer",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=True,
        )

    def submit_review(
        self,
        *,
        finding_id: str,
        concurs: bool,
        comments: list[str],
    ) -> ReviewNote:
        self._authorize("repo.read_file", finding_id=finding_id)
        note = ReviewNote(
            finding_id=finding_id,
            concurs=concurs,
            advisory_only=True,
            comments=comments,
        )
        self._bb.append_event(
            mission_id=self.mission_id,
            actor=self.agent_id,
            event_type=EventType.REVIEW_NOTE_RECORDED,
            payload=note.model_dump(mode="json"),
            finding_id=finding_id,
        )
        return note


class AdvisoryManagerAgent(BaseSpecialistAgent):
    """Read-only advisory manager; produces executive status briefs without state-transition authority."""

    def __init__(self, *, mission_id: str, blackboard: Blackboard, policy: PolicyEngine) -> None:
        super().__init__(
            agent_id="manager",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=True,
        )

    def summarize_mission(self) -> AdvisoryStatusBrief:
        self._authorize("blackboard.read")
        events = self._bb.list_events(mission_id=self.mission_id)
        finding_states: dict[str, Any] = {}
        for ev in events:
            if ev.finding_id and ev.event_type == EventType.CANDIDATE_CREATED:
                finding_states[ev.finding_id] = "CANDIDATE"
            elif ev.finding_id and ev.event_type == EventType.FINDING_STATE_CHANGED:
                finding_states[ev.finding_id] = ev.payload.get("to_state", "UNKNOWN")
        open_count = sum(
            1 for st in finding_states.values() if st not in ("CLOSED", "REJECTED", "ACCEPTED_RISK", "ABORTED")
        )
        return AdvisoryStatusBrief(
            mission_id=self.mission_id,
            total_events=len(events),
            open_findings=open_count,
            recommendation="Continue remediation" if open_count > 0 else "Mission ready for closeout",
        )
