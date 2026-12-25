"""Per-role Tool Capability Matrix (§7.4), deterministic CP-2 classifier (§7.5), and PolicyEngine."""

from __future__ import annotations

from datetime import datetime

from jamie.core.blackboard import Blackboard
from jamie.core.schemas import (
    EventType,
    Hypothesis,
    OraclePredicate,
)
from jamie.policy.roe import RoEConfig, url_in_scope, verify_roe_authorization


class PolicyViolationError(PermissionError):
    """Raised when an agent attempts a tool call or target action outside policy."""


# Per-role Tool Capability Matrix (§7.4)
DEFAULT_ROLE_TOOLS: dict[str, frozenset[str]] = {
    "orchestrator": frozenset(
        {
            "repo.read_file",
            "repo.search",
            "scm.push_pr",
            "containment.execute",
            "checkpoint.raise",
        }
    ),
    "manager": frozenset({"repo.read_file", "repo.search", "blackboard.read"}),
    "reviewer_engineer": frozenset({"repo.read_file", "repo.search", "blackboard.read"}),
    "security_engineer": frozenset(
        {
            "repo.read_file",
            "repo.search",
            "blackboard.read",
            "scanner.semgrep",
            "scanner.ast_routes",
            "scanner.purpleguard",
        }
    ),
    "security_systems_engineer": frozenset(
        {
            "repo.read_file",
            "repo.search",
            "blackboard.read",
            "scanner.checkov",
            "scanner.iac_policy",
        }
    ),
    "red_team": frozenset(
        {
            "repo.read_file",
            "repo.search",
            "blackboard.read",
            "recon.http_probe",
        }
    ),
    "pen_tester": frozenset(
        {
            "repo.read_file",
            "repo.search",
            "blackboard.read",
            "sandbox.run_poc",
            "gateway.http_request",
        }
    ),
    "swe_agent": frozenset(
        {
            "repo.read_file",
            "repo.search",
            "blackboard.read",
            "worktree.apply_patch",
        }
    ),
    "test_engineer": frozenset(
        {
            "repo.read_file",
            "repo.search",
            "blackboard.read",
            "worktree.write_test",
        }
    ),
    "quality_engineer": frozenset(
        {
            "repo.read_file",
            "repo.search",
            "blackboard.read",
            "quality.run_gates",
        }
    ),
    "blue_team": frozenset(
        {
            "repo.read_file",
            "repo.search",
            "blackboard.read",
            "detection.replay_rule",
        }
    ),
    "supply_chain_engineer": frozenset(
        {
            "repo.read_file",
            "repo.search",
            "blackboard.read",
            "scanner.sca",
        }
    ),
    "forensics_analyst": frozenset({"blackboard.read"}),
    "compliance_analyst": frozenset({"blackboard.read"}),
}

_READ_ONLY_HTTP_VERBS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})


def classify_cp2_intrusive(hypothesis: Hypothesis, roe: RoEConfig) -> tuple[bool, str]:
    """Deterministic CP-2 intrusiveness classifier (§7.5) — zero LLM involvement."""
    if roe.autonomy.always_confirm_exploits:
        return True, "roe.autonomy.always_confirm_exploits is enabled"
    if roe.scope.network_mode != "docker_internal":
        return True, f"non-lab network_mode={roe.scope.network_mode!r} requires CP-2"
    if hypothesis.oracle_contract.predicate == OraclePredicate.CRASH_SIGNAL:
        return True, "crash_signal predicate is classified intrusive"
    if hypothesis.http_method.upper() not in _READ_ONLY_HTTP_VERBS:
        return True, f"non-read-only HTTP verb {hypothesis.http_method} requires CP-2"
    if hypothesis.mutates_state:
        return True, "hypothesis declares state mutation"
    return False, "non-intrusive isolated lab hypothesis"


class PolicyEngine:
    """Fail-closed policy enforcement at the Tool Gateway."""

    def __init__(
        self,
        roe: RoEConfig,
        blackboard: Blackboard | None = None,
        *,
        hmac_key: str | None = None,
    ) -> None:
        self._roe = roe
        self._bb = blackboard
        self._hmac_key = hmac_key

    @property
    def roe(self) -> RoEConfig:
        return self._roe

    def assert_window_active(self, now_utc: datetime | None = None) -> None:
        verify_roe_authorization(self._roe, hmac_key=self._hmac_key, now_utc=now_utc)

    def authorize_tool_call(
        self,
        *,
        agent_role: str,
        tool_name: str,
        target_url: str | None = None,
        finding_id: str | None = None,
    ) -> None:
        """Fail-closed check of per-role tool allowlist and optional URL scope."""
        allowed = DEFAULT_ROLE_TOOLS.get(agent_role, frozenset())
        if tool_name not in allowed:
            self._log_violation(
                agent_role=agent_role,
                tool_name=tool_name,
                reason=f"tool {tool_name!r} not in allowlist for role {agent_role!r}",
                finding_id=finding_id,
            )
            raise PolicyViolationError(
                f"Role {agent_role!r} is not permitted to invoke tool {tool_name!r}"
            )

        if target_url is not None:
            if not url_in_scope(target_url, self._roe):
                self._log_violation(
                    agent_role=agent_role,
                    tool_name=tool_name,
                    reason=f"target URL {target_url!r} is out of RoE scope or blocked",
                    finding_id=finding_id,
                )
                raise PolicyViolationError(
                    f"Target URL {target_url!r} is out of RoE scope or blocked"
                )
            self._enforce_egress_guard(
                agent_role=agent_role,
                tool_name=tool_name,
                target_url=target_url,
                finding_id=finding_id,
            )

    def _enforce_egress_guard(
        self,
        *,
        agent_role: str,
        tool_name: str,
        target_url: str,
        finding_id: str | None,
    ) -> None:
        """Apply punycode/IDNA normalization and IP/6to4/metadata egress validation."""
        from urllib.parse import urlparse

        from jamie.policy.egress import EgressBlockedError, is_blocked_ip, normalize_hostname, validate_egress_target

        parsed = urlparse(target_url)
        host = parsed.hostname or ""
        try:
            norm_host = normalize_hostname(host)
            # Direct IP literals are checked immediately regardless of network_mode
            try:
                if is_blocked_ip(norm_host, allow_loopback=(self._roe.scope.network_mode == "docker_internal")):
                    raise EgressBlockedError(f"Direct IP {norm_host!r} is blocked by egress policy")
            except ValueError:
                # Hostname (not an IP literal): in egress_proxy mode also resolve & validate DNS IPs
                if self._roe.scope.network_mode == "egress_proxy":
                    allowed = frozenset(
                        normalize_hostname(urlparse(u).hostname or "")
                        for u in self._roe.scope.urls
                        if urlparse(u).hostname
                    )
                    validate_egress_target(target_url, allowed_hosts=allowed, allow_loopback=False)
        except EgressBlockedError as exc:
            self._log_violation(
                agent_role=agent_role,
                tool_name=tool_name,
                reason=str(exc),
                finding_id=finding_id,
            )
            raise PolicyViolationError(str(exc)) from exc

    def _log_violation(
        self,
        *,
        agent_role: str,
        tool_name: str,
        reason: str,
        finding_id: str | None,
    ) -> None:
        if self._bb is not None:
            self._bb.append_event(
                mission_id=self._roe.mission_id,
                actor="policy_engine",
                event_type=EventType.POLICY_VIOLATION_BLOCKED,
                payload={"agent_role": agent_role, "tool_name": tool_name, "reason": reason},
                finding_id=finding_id,
            )
