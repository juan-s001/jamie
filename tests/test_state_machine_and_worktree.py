"""Tests for P1.2: Deterministic Mission/Finding state machines, crash recovery, and worktree path guards."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from jamie.core.blackboard import Blackboard
from jamie.core.schemas import Candidate, CheckpointAction, EventType, FindingState, MissionState
from jamie.core.state_machine import DeterministicOrchestrator, InvalidTransitionError
from jamie.core.worktree import (
    PathGuardViolationError,
    create_isolated_worktree,
    git_head_sha,
    remove_isolated_worktree,
    validate_patch_candidate_paths,
    validate_test_suite_paths,
)


def _sample_candidate(finding_id: str = "F-1", path: str = "app/routes.py") -> Candidate:
    return Candidate(
        finding_id=finding_id,
        asset_id="lab-app",
        sink_symbol="get_invoice",
        file_path=path,
        cwe="CWE-89",
        title="SQLi",
        source_tool="semgrep",
    )


def test_full_tier2_finding_lifecycle_and_crash_resume(tmp_path: Path) -> None:
    db_path = tmp_path / "bb.db"
    base_sha = "a" * 40
    with Blackboard(db_path) as bb:
        orch = DeterministicOrchestrator(bb, mission_id="m-1", tier=2)
        orch.initialize_mission()
        orch.transition_mission(MissionState.PREFLIGHT)
        orch.transition_mission(MissionState.RUNNING)

        created, _ = orch.register_candidate(_sample_candidate("F-1", r"app\routes.py"))
        assert created is True
        # Duplicate with POSIX path must deduplicate cleanly
        created_dup, _ = orch.register_candidate(_sample_candidate("F-2", "app/routes.py"))
        assert created_dup is False

        orch.transition_finding("F-1", FindingState.HYPOTHESIS, guard="P")
        orch.transition_finding("F-1", FindingState.WAITING_HUMAN, guard="P")
        orch.resolve_checkpoint_action("F-1", CheckpointAction.APPROVE, actor="human:juan")
        bb.append_event(
            mission_id="m-1",
            actor="oracle.verification",
            event_type=EventType.ORACLE_PASSED,
            payload={"verified": True, "predicate_type": "canary_row"},
            finding_id="F-1",
        )
        orch = DeterministicOrchestrator.resume_from_blackboard(bb, "m-1")
        orch.transition_finding("F-1", FindingState.VERIFIED, guard="O")
        orch.transition_finding("F-1", FindingState.REMEDIATING, guard="P")
        orch.transition_finding("F-1", FindingState.PATCH_CANDIDATE, guard="O", base_commit_sha=base_sha)
        # Exploit replay bypassed patch -> back to REMEDIATING
        orch.transition_finding("F-1", FindingState.REMEDIATING, guard="O", reason="variant bypass")
        orch.transition_finding("F-1", FindingState.PATCH_CANDIDATE, guard="O", base_commit_sha=base_sha)
        bb.append_event(
            mission_id="m-1",
            actor="oracle.replay",
            event_type=EventType.ORACLE_PASSED,
            payload={"kind": "replay", "patch_holds": True},
            finding_id="F-1",
        )
        orch = DeterministicOrchestrator.resume_from_blackboard(bb, "m-1")
        orch.transition_finding("F-1", FindingState.REPLAY_BLOCKED, guard="O")
        # Advisory Reviewer gets max 1 rework loop
        orch.transition_finding("F-1", FindingState.REMEDIATING, guard="P", is_reviewer_rework=True)
        orch.transition_finding("F-1", FindingState.PATCH_CANDIDATE, guard="O", base_commit_sha=base_sha)
        orch.transition_finding("F-1", FindingState.REPLAY_BLOCKED, guard="O")
        with pytest.raises(InvalidTransitionError, match="Reviewer rework cap"):
            orch.transition_finding("F-1", FindingState.REMEDIATING, guard="P", is_reviewer_rework=True)

        orch.transition_finding("F-1", FindingState.AWAITING_APPROVAL, guard="P")
        # Stale HEAD must block CLOSED
        with pytest.raises(InvalidTransitionError, match="Stale PatchCandidate"):
            orch.resolve_checkpoint_action(
                "F-1", CheckpointAction.APPROVE, actor="human:juan", current_head_sha="b" * 40
            )
        # Matching HEAD allows CLOSED
        orch.resolve_checkpoint_action(
            "F-1", CheckpointAction.APPROVE, actor="human:juan", current_head_sha=base_sha
        )
        assert orch.mission.findings["F-1"].state == FindingState.CLOSED

    # Crash-safe resume reconstructs exact state & verifies hash chain
    with Blackboard(db_path) as bb:
        resumed = DeterministicOrchestrator.resume_from_blackboard(bb, "m-1")
        assert resumed.mission.state == MissionState.RUNNING
        assert resumed.mission.findings["F-1"].state == FindingState.CLOSED
        assert resumed.mission.findings["F-1"].reviewer_reworks == 1


def test_tier1_unverified_proposal_route(tmp_path: Path) -> None:
    with Blackboard(tmp_path / "t1.db") as bb:
        orch = DeterministicOrchestrator(bb, mission_id="m-t1", tier=1)
        orch.initialize_mission()
        orch.register_candidate(_sample_candidate("F-1"))

        with pytest.raises(InvalidTransitionError):
            orch.transition_finding("F-1", FindingState.HYPOTHESIS, guard="P")

        orch.transition_finding("F-1", FindingState.UNVERIFIED_PROPOSAL, guard="P")
        orch.transition_finding("F-1", FindingState.AWAITING_APPROVAL, guard="P")
        orch.resolve_checkpoint_action("F-1", CheckpointAction.REQUEST_CHANGES, actor="human:juan")
        assert orch.mission.findings["F-1"].state == FindingState.UNVERIFIED_PROPOSAL


def test_worktree_path_guards_block_reward_hacking() -> None:
    assert validate_test_suite_paths(["tests/test_sqli.py", r"tests\unit\test_idor.py"]) == [
        "tests/test_sqli.py",
        "tests/unit/test_idor.py",
    ]
    with pytest.raises(PathGuardViolationError):
        validate_test_suite_paths(["tests/conftest.py"])
    with pytest.raises(PathGuardViolationError):
        validate_test_suite_paths(["src/app.py"])

    assert validate_patch_candidate_paths(["app/routes.py"]) == ["app/routes.py"]
    for forbidden in [
        "tests/test_sqli.py",
        "conftest.py",
        "pyproject.toml",
        "pytest.ini",
        ".github/workflows/ci.yml",
        "Dockerfile",
    ]:
        with pytest.raises(PathGuardViolationError):
            validate_patch_candidate_paths([forbidden])

    # CP-3 elevation allows config edit, but NEVER tests/**
    assert validate_patch_candidate_paths(["pyproject.toml"], allow_config_edit=True) == ["pyproject.toml"]
    with pytest.raises(PathGuardViolationError):
        validate_patch_candidate_paths(["tests/test_sqli.py"], allow_config_edit=True)


def test_isolated_git_worktree_lifecycle(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    sha = git_head_sha(repo)
    wt = create_isolated_worktree(repo, tmp_path / "wt-1", sha)
    assert (wt / "app.py").read_text(encoding="utf-8") == "print('hi')\n"
    remove_isolated_worktree(repo, wt)
    assert not wt.exists()
