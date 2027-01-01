"""Commit 3 (v0.2.1) tests: Substantive diff guard (reject comment-only edits) & function-scoped replay precision."""

from __future__ import annotations

import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from jamie.checkpoints.approvals import MultiChannelApprovalRouter, SignedApprovalToken, sign_approval_token
from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointAction
from jamie.policy.roe import sign_roe_hmac
from jamie.runtime.runner import resume_mission, run_mission


def _setup_multi_cwe22_repo(tmp_path: Path, secret: str) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "files.py").write_text(
        "import os\n\n"
        "def read_one(name):\n"
        "    return open(os.path.join('/srv/a', name)).read()\n\n"
        "def read_two(name):\n"
        "    return open(os.path.join('/srv/b', name)).read()\n\n"
        "def read_three(name):\n"
        "    return open(os.path.join('/srv/c', name)).read()\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "dev@localhost"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Dev"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

    now = datetime.now(UTC)
    roe_dict: dict[str, Any] = {
        "version": "1.0",
        "mission_id": "m-v021-c3",
        "authorization": {
            "asset_owner": "Local Test",
            "contact": "test@localhost",
            "window_utc": {
                "start": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "end": (now + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            "legal_basis": "Local unit test",
            "signature": {"scheme": "hmac-sha256", "signer": "tester", "value": ""},
        },
        "scope": {"repos": [str(repo.resolve())], "urls": []},
        "autonomy": {"tier": 2, "checkpoint_timeout_s": 300, "optional_agents": []},
        "budgets": {"max_cost_usd_mission": 0.0, "max_retries_per_finding": 2},
    }
    roe_dict["authorization"]["signature"]["value"] = sign_roe_hmac(roe_dict, secret)
    roe_path = tmp_path / "roe.yaml"
    roe_path.write_text(yaml.safe_dump(roe_dict, sort_keys=False), encoding="utf-8")
    db_path = tmp_path / "bb.sqlite"

    run_mission(roe_path=roe_path, db_path=db_path, target_repo=repo, hmac_key=secret)
    bb = Blackboard(db_path)
    try:
        mgr = CheckpointManager(bb, mission_id="m-v021-c3", require_signed_approvals=True)
        router = MultiChannelApprovalRouter(mgr, channel_secrets={"human": secret})
        for idx, cp in enumerate(mgr.list_checkpoints(pending_only=True)):
            tok = sign_approval_token(
                SignedApprovalToken(
                    channel="human",
                    checkpoint_id=cp.checkpoint_id,
                    action=CheckpointAction.APPROVE,
                    actor="alice",
                    nonce=f"cp4-v021-c3-{idx}",
                ),
                secret,
            )
            router.process_approval(tok)
    finally:
        bb.close()

    return repo, roe_path, db_path


def test_comment_only_diff_is_rejected_before_patch_candidate(tmp_path: Path) -> None:
    secret = "v021-c3-comment"
    repo, roe_path, db_path = _setup_multi_cwe22_repo(tmp_path, secret)

    # Append a comment-only edit to files.py
    files_py = repo / "files.py"
    files_py.write_text(files_py.read_text(encoding="utf-8") + "\n# dummy comment only\n", encoding="utf-8")

    res = resume_mission(
        roe_path=roe_path,
        db_path=db_path,
        target_repo=repo,
        hmac_key=secret,
        verify_cmd=[sys.executable, "-c", "import os; print(f'JAMIE_VERIFIED:{os.environ[\"JAMIE_FINDING_ID\"]}:{os.environ[\"JAMIE_VERIFY_NONCE\"]}')"],
    )
    assert res.findings_verified == 3
    assert res.findings_patched == 0
    assert res.findings_closed == 0
    assert res.findings_awaiting_evidence == 3


def test_fixing_one_of_three_same_sink_functions_closes_exactly_one_finding(tmp_path: Path) -> None:
    secret = "v021-c3-scoped"
    repo, roe_path, db_path = _setup_multi_cwe22_repo(tmp_path, secret)

    # Fix ONLY read_one() with os.path.basename; leave read_two() and read_three() vulnerable
    (repo / "files.py").write_text(
        "import os\n\n"
        "def read_one(name):\n"
        "    safe = os.path.basename(name)\n"
        "    return open(os.path.join('/srv/a', safe)).read()\n\n"
        "def read_two(name):\n"
        "    return open(os.path.join('/srv/b', name)).read()\n\n"
        "def read_three(name):\n"
        "    return open(os.path.join('/srv/c', name)).read()\n",
        encoding="utf-8",
    )

    res = resume_mission(
        roe_path=roe_path,
        db_path=db_path,
        target_repo=repo,
        hmac_key=secret,
        verify_cmd=[sys.executable, "-c", "import os; print(f'JAMIE_VERIFIED:{os.environ[\"JAMIE_FINDING_ID\"]}:{os.environ[\"JAMIE_VERIFY_NONCE\"]}')"],
    )
    assert res.findings_verified == 3
    assert res.findings_closed == 1
    assert res.findings_replay_blocked == 1
    assert res.findings_awaiting_evidence == 2
