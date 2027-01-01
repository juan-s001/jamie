"""Commit 2 (v0.2.1) tests: Per-finding parameterized --verify-cmd and rejection of vacuous no-ops."""

from __future__ import annotations

import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from jamie.checkpoints.approvals import MultiChannelApprovalRouter, SignedApprovalToken, sign_approval_token
from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointAction
from jamie.policy.roe import sign_roe_hmac
from jamie.runtime.runner import resume_mission, run_mission


def _setup_two_finding_mission(tmp_path: Path, secret: str) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a_sqli.py").write_text(
        "def find_user(cur, uid):\n"
        "    return cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n",
        encoding="utf-8",
    )
    (repo / "b_cmdi.py").write_text(
        "import subprocess\n"
        "def ping(host):\n"
        "    return subprocess.run(f'ping -c 1 {host}', shell=True)\n",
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
        "mission_id": "m-v021-c2",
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
        mgr = CheckpointManager(bb, mission_id="m-v021-c2", require_signed_approvals=True)
        router = MultiChannelApprovalRouter(mgr, channel_secrets={"human": secret})
        for idx, cp in enumerate(mgr.list_checkpoints(pending_only=True)):
            tok = sign_approval_token(
                SignedApprovalToken(
                    channel="human",
                    checkpoint_id=cp.checkpoint_id,
                    action=CheckpointAction.APPROVE,
                    actor="alice",
                    nonce=f"cp4-v021-{idx}",
                ),
                secret,
            )
            router.process_approval(tok)
    finally:
        bb.close()

    return repo, roe_path, db_path


def test_verify_cmd_receives_per_finding_env_and_placeholders(tmp_path: Path) -> None:
    secret = "v021-c2-secret"
    repo, roe_path, db_path = _setup_two_finding_mission(tmp_path, secret)

    # Verifier exits 0 ONLY for a_sqli.py (checking both env var AND {file}/{cwe} placeholders)
    verifier = tmp_path / "verify_one.py"
    verifier.write_text(
        "import os, sys\n"
        "arg_file, arg_cwe = sys.argv[1], sys.argv[2]\n"
        "assert os.environ['JAMIE_FINDING_FILE'] == arg_file\n"
        "assert os.environ['JAMIE_FINDING_CWE'] == arg_cwe\n"
        "assert os.environ['JAMIE_FINDING_ID']\n"
        "if arg_file == 'a_sqli.py':\n"
        "    print(f'JAMIE_VERIFIED:{os.environ[\"JAMIE_FINDING_ID\"]}:{os.environ[\"JAMIE_VERIFY_NONCE\"]}')\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n",
        encoding="utf-8",
    )

    res = resume_mission(
        roe_path=roe_path,
        db_path=db_path,
        target_repo=repo,
        hmac_key=secret,
        verify_cmd=[sys.executable, str(verifier), "{file}", "{cwe}"],
    )
    assert res.findings_processed == 2
    assert res.findings_verified == 1
    assert res.findings_aborted == 1


def test_vacuous_noop_verify_cmd_is_rejected_fail_closed(tmp_path: Path) -> None:
    secret = "v021-c2-noop"
    repo, roe_path, db_path = _setup_two_finding_mission(tmp_path, secret)

    with pytest.raises(ValueError, match="vacuous no-op"):
        resume_mission(
            roe_path=roe_path,
            db_path=db_path,
            target_repo=repo,
            hmac_key=secret,
            verify_cmd=["true"],
        )
