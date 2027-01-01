"""Tests for P1.3: RoE canonical JSON signing, window enforcement, tool capability matrix, and CP-2 classifier."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType, Hypothesis, OracleContract, OraclePredicate
from jamie.policy.gateway import PolicyEngine, PolicyViolationError, classify_cp2_intrusive
from jamie.policy.roe import (
    RoEConfig,
    RoEValidationError,
    is_blocked_metadata_host,
    load_roe,
    sign_roe_hmac,
    url_in_scope,
    verify_roe_authorization,
)


def _build_roe_dict(
    *,
    hmac_key: str = "test-signing-key",
    network_mode: str = "docker_internal",
    always_confirm: bool = False,
) -> dict:
    now = datetime.now(UTC)
    doc = {
        "version": "1.0",
        "mission_id": "lab-test-001",
        "authorization": {
            "asset_owner": "Jamie Lab",
            "contact": "sec@example.internal",
            "window_utc": {
                "start": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "end": (now + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            "legal_basis": "self-owned-lab",
            "signature": {"scheme": "hmac-sha256", "signer": "operator@example.internal", "value": ""},
        },
        "autonomy": {
            "tier": 2,
            "checkpoints": ["CP-2", "CP-4", "CP-6"],
            "always_confirm_exploits": always_confirm,
            "checkpoint_timeout_s": 3600,
            "optional_agents": [],
        },
        "scope": {
            "repos": ["./lab/app"],
            "urls": ["http://lab-app:8000"],
            "network_mode": network_mode,
        },
    }
    doc["authorization"]["signature"]["value"] = sign_roe_hmac(doc, hmac_key)
    return doc


def test_roe_canonical_hmac_signing_tamper_and_window_checks(tmp_path: Path) -> None:
    key = "unit-test-hmac-key"
    now = datetime.now(UTC)
    doc = _build_roe_dict(hmac_key=key)
    roe_path = tmp_path / "roe.yaml"
    roe_path.write_text(yaml.safe_dump(doc), encoding="utf-8")

    roe = load_roe(roe_path)
    verify_roe_authorization(roe, hmac_key=key, now_utc=now)

    # Expired window must fail closed
    with pytest.raises(RoEValidationError, match="window is not active"):
        verify_roe_authorization(roe, hmac_key=key, now_utc=now + timedelta(days=60))

    # Wrong HMAC key / tampered document must fail closed
    with pytest.raises(RoEValidationError, match="signature verification failed"):
        verify_roe_authorization(roe, hmac_key="wrong-key", now_utc=now)


def test_metadata_blocking_and_url_scope_checks() -> None:
    roe = RoEConfig.model_validate(_build_roe_dict())
    assert url_in_scope("http://lab-app:8000/api/invoices/101", roe)
    assert not url_in_scope("http://evil.example.com/", roe)
    assert not url_in_scope("http://169.254.169.254/latest/meta-data/", roe)
    assert is_blocked_metadata_host("169.254.169.254")
    assert is_blocked_metadata_host("::ffff:169.254.169.254")
    assert is_blocked_metadata_host("2002:a9fe:a9fe::1")
    assert not is_blocked_metadata_host("10.0.0.5")


def test_policy_engine_enforces_per_role_tool_allowlist_and_logs_violations(tmp_path: Path) -> None:
    roe = RoEConfig.model_validate(_build_roe_dict())
    with Blackboard(tmp_path / "pol.db") as bb:
        engine = PolicyEngine(roe, bb, hmac_key="test-signing-key")

        # Allowed calls
        engine.authorize_tool_call(agent_role="manager", tool_name="repo.read_file")
        engine.authorize_tool_call(
            agent_role="pen_tester",
            tool_name="gateway.http_request",
            target_url="http://lab-app:8000/api/invoices/101",
        )

        # Denied: Manager/Reviewer cannot write or push; Pen Tester cannot write repo; SWE cannot push PR
        with pytest.raises(PolicyViolationError):
            engine.authorize_tool_call(agent_role="manager", tool_name="worktree.apply_patch")
        with pytest.raises(PolicyViolationError):
            engine.authorize_tool_call(agent_role="pen_tester", tool_name="worktree.apply_patch")
        with pytest.raises(PolicyViolationError):
            engine.authorize_tool_call(agent_role="swe_agent", tool_name="scm.push_pr")
        # Denied: out-of-scope URL
        with pytest.raises(PolicyViolationError):
            engine.authorize_tool_call(
                agent_role="pen_tester",
                tool_name="gateway.http_request",
                target_url="http://169.254.169.254/latest/meta-data/",
            )

        events = bb.list_events(mission_id=roe.mission_id)
        blocked = [e for e in events if e.event_type == EventType.POLICY_VIOLATION_BLOCKED]
        assert len(blocked) == 4
        assert bb.verify_chain() == 4


def test_deterministic_cp2_intrusiveness_classifier() -> None:
    roe_lab = RoEConfig.model_validate(_build_roe_dict())
    roe_ext = RoEConfig.model_validate(_build_roe_dict(network_mode="egress_proxy"))
    roe_strict = RoEConfig.model_validate(_build_roe_dict(always_confirm=True))

    h_get = Hypothesis(
        finding_id="F-1",
        endpoint="/api/invoices/101",
        http_method="GET",
        attack_plan="Test IDOR read",
        oracle_contract=OracleContract(predicate=OraclePredicate.CROSS_IDENTITY_DIFFERENTIAL),
    )
    assert classify_cp2_intrusive(h_get, roe_lab)[0] is False
    assert classify_cp2_intrusive(h_get, roe_ext)[0] is True
    assert classify_cp2_intrusive(h_get, roe_strict)[0] is True

    h_del = Hypothesis(
        finding_id="F-2",
        endpoint="/api/invoices/101",
        http_method="DELETE",
        attack_plan="Test IDOR delete",
        oracle_contract=OracleContract(predicate=OraclePredicate.CROSS_IDENTITY_DIFFERENTIAL),
    )
    assert classify_cp2_intrusive(h_del, roe_lab)[0] is True

    h_crash = Hypothesis(
        finding_id="F-3",
        endpoint="/api/parse",
        http_method="POST",
        attack_plan="Test crash",
        oracle_contract=OracleContract(predicate=OraclePredicate.CRASH_SIGNAL),
    )
    assert classify_cp2_intrusive(h_crash, roe_lab)[0] is True
