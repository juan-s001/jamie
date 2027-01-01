"""PurePosixPath worktree write guards and isolated git worktree helpers (§4.2)."""

from __future__ import annotations

import subprocess
from pathlib import Path, PurePosixPath

from jamie.core.schemas import normalize_posix_path

_TEST_DIR_NAMES: frozenset[str] = frozenset({"test", "tests", "__tests__"})

_SWE_DENIED_EXACT_NAMES: frozenset[str] = frozenset(
    {
        "conftest.py",
        "sitecustomize.py",
        "usercustomize.py",
        "pyproject.toml",
        "setup.cfg",
        "setup.py",
        "pytest.ini",
        "tox.ini",
        "noxfile.py",
        "makefile",
        "purpleguard.toml",
        "roe.yaml",
        ".coveragerc",
        ".gitlab-ci.yml",
        "jenkinsfile",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "pipfile",
        "pipfile.lock",
        "poetry.lock",
        "uv.lock",
    }
)


class PathGuardViolationError(PermissionError):
    """Raised when SWE or Test Engineer attempts to modify a disallowed repository path."""


def _is_test_path(parts_lower: tuple[str, ...], lower_name: str) -> bool:
    if any(part in _TEST_DIR_NAMES for part in parts_lower[:-1]):
        return True
    if lower_name.startswith("test_") and lower_name.endswith(".py"):
        return True
    if lower_name.endswith(("_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts")):
        return True
    return False


def _is_requirements_file(lower_name: str) -> bool:
    return lower_name == "requirements.txt" or (
        lower_name.startswith("requirements") and lower_name.endswith(".txt")
    )


def validate_test_suite_paths(paths: list[str]) -> list[str]:
    """Test Engineer may only create/modify files under tests/ matching test_*.py (§4.2)."""
    if not paths:
        raise PathGuardViolationError("TestSuitePatch must modify at least one test file")
    normalized: list[str] = []
    for raw in paths:
        norm = normalize_posix_path(raw)
        pure = PurePosixPath(norm)
        parts = pure.parts
        if len(parts) < 2 or parts[0].lower() != "tests":
            raise PathGuardViolationError(
                f"TestSuitePatch path must reside under tests/: {raw!r}"
            )
        if not (pure.name.lower().startswith("test_") and pure.name.lower().endswith(".py")):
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
    """SWE is hard-denied from editing tests (case-insensitive, anywhere), CI, build/dep configs, or Python startup hooks."""
    if not paths:
        raise PathGuardViolationError("PatchCandidate must modify at least one file")
    normalized: list[str] = []
    for raw in paths:
        norm = normalize_posix_path(raw)
        pure = PurePosixPath(norm)
        parts_lower = tuple(p.lower() for p in pure.parts)
        lower_name = pure.name.lower()

        if _is_test_path(parts_lower, lower_name):
            raise PathGuardViolationError(
                f"SWE PatchCandidate is hard-denied from editing test files: {raw!r}"
            )
        if not allow_config_edit:
            if lower_name in _SWE_DENIED_EXACT_NAMES or _is_requirements_file(lower_name):
                raise PathGuardViolationError(
                    f"SWE PatchCandidate cannot edit config/dependency/hook file {raw!r} without CP-3 elevation"
                )
            if lower_name.startswith("dockerfile") or lower_name.endswith(".dockerfile"):
                raise PathGuardViolationError(
                    f"SWE PatchCandidate cannot edit Dockerfile {raw!r} without CP-3 elevation"
                )
            if ".github" in parts_lower or ".circleci" in parts_lower:
                raise PathGuardViolationError(
                    f"SWE PatchCandidate cannot edit CI configuration {raw!r} without CP-3 elevation"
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


def git_changed_files(worktree_path: Path) -> list[str]:
    """Return actual modified, staged, and untracked file paths in `worktree_path`."""
    proc = subprocess.run(
        ["git", "-C", str(worktree_path), "status", "--porcelain", "-uall"],
        capture_output=True,
        text=True,
        check=True,
    )
    changed: list[str] = []
    for line in proc.stdout.splitlines():
        if len(line) < 4:
            continue
        path_part = line[3:].strip()
        if " -> " in path_part:
            path_part = path_part.split(" -> ", 1)[1].strip()
        if path_part:
            changed.append(normalize_posix_path(path_part.strip('"')))
    return changed


def git_file_has_substantive_diff(worktree_path: Path, rel_file: str) -> bool:
    """Return True only if `rel_file` has at least one non-blank, non-comment code change vs HEAD."""
    norm = normalize_posix_path(rel_file)
    proc = subprocess.run(
        ["git", "-C", str(worktree_path), "diff", "-U0", "HEAD", "--", norm],
        capture_output=True,
        text=True,
        check=False,
    )
    diff_text = proc.stdout
    if not diff_text.strip():
        # Untracked new file: check if file exists and contains any non-comment code line
        candidate = (worktree_path / norm).resolve()
        if not candidate.is_file():
            return False
        for line in candidate.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                return True
        return False

    for line in diff_text.splitlines():
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith(("+", "-")):
            content = line[1:].strip()
            if content and not content.startswith("#"):
                return True
    return False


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
