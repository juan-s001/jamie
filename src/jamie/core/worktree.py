"""PurePosixPath worktree write guards and isolated git worktree helpers (§4.2)."""

from __future__ import annotations

import subprocess
from pathlib import Path, PurePosixPath

from jamie.core.schemas import normalize_posix_path

_SWE_DENIED_EXACT_NAMES: frozenset[str] = frozenset(
    {
        "conftest.py",
        "pyproject.toml",
        "setup.cfg",
        "setup.py",
        "pytest.ini",
        "tox.ini",
        "makefile",
        "purpleguard.toml",
        "roe.yaml",
    }
)


class PathGuardViolationError(PermissionError):
    """Raised when SWE or Test Engineer attempts to modify a disallowed repository path."""


def validate_test_suite_paths(paths: list[str]) -> list[str]:
    """Test Engineer may only create/modify files under tests/ matching test_*.py (§4.2)."""
    if not paths:
        raise PathGuardViolationError("TestSuitePatch must modify at least one test file")
    normalized: list[str] = []
    for raw in paths:
        norm = normalize_posix_path(raw)
        pure = PurePosixPath(norm)
        parts = pure.parts
        if len(parts) < 2 or parts[0] != "tests":
            raise PathGuardViolationError(
                f"TestSuitePatch path must reside under tests/: {raw!r}"
            )
        if not (pure.name.startswith("test_") and pure.name.endswith(".py")):
            raise PathGuardViolationError(
                f"TestSuitePatch filename must match test_*.py: {raw!r}"
            )
        normalized.append(norm)
    return normalized


def validate_patch_candidate_paths(
    paths: list[str],
    *,
    allow_config_edit: bool = False,
) -> list[str]:
    """SWE is hard-denied from editing tests/**, test/build configs, CI, or Dockerfiles unless CP-3 elevated."""
    if not paths:
        raise PathGuardViolationError("PatchCandidate must modify at least one file")
    normalized: list[str] = []
    for raw in paths:
        norm = normalize_posix_path(raw)
        pure = PurePosixPath(norm)
        parts = pure.parts
        lower_name = pure.name.lower()

        if parts[0] == "tests":
            raise PathGuardViolationError(
                f"SWE PatchCandidate is hard-denied from editing tests/**: {raw!r}"
            )
        if not allow_config_edit:
            if lower_name in _SWE_DENIED_EXACT_NAMES:
                raise PathGuardViolationError(
                    f"SWE PatchCandidate cannot edit config file {raw!r} without CP-3 elevation"
                )
            if lower_name.startswith("dockerfile") or lower_name.endswith(".dockerfile"):
                raise PathGuardViolationError(
                    f"SWE PatchCandidate cannot edit Dockerfile {raw!r} without CP-3 elevation"
                )
            if len(parts) >= 2 and parts[0] == ".github" and parts[1] == "workflows":
                raise PathGuardViolationError(
                    f"SWE PatchCandidate cannot edit CI workflow {raw!r} without CP-3 elevation"
                )
        normalized.append(norm)
    return normalized


def git_head_sha(repo_path: Path) -> str:
    """Return the current HEAD commit SHA of a git repository."""
    proc = subprocess.run(
        ["git", "-C", str(repo_path), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def create_isolated_worktree(repo_path: Path, worktree_path: Path, commit_sha: str) -> Path:
    """Create a detached isolated git worktree at commit_sha."""
    worktree_path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "-C", str(repo_path), "worktree", "add", "--detach", str(worktree_path), commit_sha],
        capture_output=True,
        text=True,
        check=True,
    )
    return worktree_path


def remove_isolated_worktree(repo_path: Path, worktree_path: Path) -> None:
    """Force-remove a detached isolated git worktree cleanly."""
    subprocess.run(
        ["git", "-C", str(repo_path), "worktree", "remove", "--force", str(worktree_path)],
        capture_output=True,
        text=True,
        check=False,
    )
