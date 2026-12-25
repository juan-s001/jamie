"""Regression tests for Commit 3: hardened SWE/Test path guards, real git diff inspection, and wired egress guard."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from jamie.agents.phase1 import SweAgent, TestEngineerAgent
from jamie.core.blackboard import Blackboard
from jamie.core.worktree import PathGuardViolationError, validate_patch_candidate_paths
from jamie.models.router import ModelConfigError, _validate_endpoint_url
from jamie.policy.gateway import PolicyEngine, PolicyViolationError
from jamie.policy.roe import load_roe

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(
    "bad_path",
    [
        "test/test_auth.py",
        "src/tests/test_api.py",
        "Tests/test_case_bypass.py",
        "app/helper_test.py",
        ".gitlab-ci.yml",
        "Jenkinsfile",
        "noxfile.py",
        "requirements.txt",
        "requirements-dev.txt",
        "package.json",
        ".coveragerc",
        "sitecustomize.py",
        "usercustomize.py",
        ".github/workflows/ci.yml",
    ],
)
def test_hardened_swe_path_guard_blocks_all_bypasses(bad_path: str) -> None:
    with pytest.raises(PathGuardViolationError):
        validate_patch_candidate_paths([bad_path])


def test_swe_agent_enforces_path_guard_against_real_git_diff(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "dev@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Dev"], check=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    # Sneak a sitecustomize.py change into the worktree while claiming only app.py was touched
    (repo / "sitecustomize.py").write_text("print('hook')\n", encoding="utf-8")

    bb = Blackboard(tmp_path / "bb.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    swe = SweAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)

    with pytest.raises(PathGuardViolationError):
        swe.record_patch_candidate(
            finding_id="f-1",
            diff_summary="claim only app.py",
            touched_files=["app.py"],
            worktree_path=repo,
        )

    # TestEngineerAgent also enforces validate_test_suite_paths
    tester = TestEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    with pytest.raises(PathGuardViolationError):
        tester.record_test_patch(finding_id="f-1", test_files=["app.py"], summary="not a test")
    bb.close()


def test_egress_guard_wired_into_policy_engine_and_model_router(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "bb.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    # Even if an attacker-supplied RoE URL list had a private IP in egress_proxy mode, PolicyEngine blocks it
    raw = roe.model_dump(mode="json")
    raw["scope"]["network_mode"] = "egress_proxy"
    raw["scope"]["urls"] = ["https://10.0.0.5:8443", "https://[2002:c0a8:0101::1]/api"]
    strict_roe = roe.model_validate(raw)
    policy = PolicyEngine(strict_roe, blackboard=bb)

    with pytest.raises(PolicyViolationError):
        policy.authorize_tool_call(
            agent_role="pen_tester",
            tool_name="gateway.http_request",
            target_url="https://10.0.0.5:8443/secret",
        )
    with pytest.raises(PolicyViolationError):
        policy.authorize_tool_call(
            agent_role="pen_tester",
            tool_name="gateway.http_request",
            target_url="https://[2002:c0a8:0101::1]/api",
        )

    # ModelRouter rejects private / metadata / 6to4 non-local endpoints
    with pytest.raises(ModelConfigError):
        _validate_endpoint_url("https://169.254.169.254/v1", is_local=False)
    with pytest.raises(ModelConfigError):
        _validate_endpoint_url("https://10.0.0.10/v1", is_local=False)
    bb.close()
