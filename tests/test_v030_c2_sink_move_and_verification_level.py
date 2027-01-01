"""Commit 2 (v0.3.0) tests: cross-function sink-move replay guard & verification_level honesty."""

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
from jamie.core.schemas import CheckpointAction, EventType
from jamie.models.redactor import SecretsVault
from jamie.oracles.predicates import evaluate_canary_row
from jamie.policy.roe import sign_roe_hmac
from jamie.runtime.runner import resume_mission, run_mission


def _setup_sqli_mission(tmp_path: Path, secret: str) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "service.py").write_text(
        "def find_user(cur, uid):\n"
        "    return cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n",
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
        "mission_id": "m-v030-c2",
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
        mgr = CheckpointManager(bb, mission_id="m-v030-c2", require_signed_approvals=True)
        router = MultiChannelApprovalRouter(mgr, channel_secrets={"human": secret})
        for idx, cp in enumerate(mgr.list_checkpoints(pending_only=True)):
            tok = sign_approval_token(
                SignedApprovalToken(
                    channel="human",
                    checkpoint_id=cp.checkpoint_id,
                    action=CheckpointAction.APPROVE,
                    actor="alice",
                    nonce=f"cp4-v030-c2-{idx}",
                ),
                secret,
            )
            router.process_approval(tok)
    finally:
        bb.close()
    return repo, roe_path, db_path


def test_moving_sink_to_new_helper_function_fails_replay(tmp_path: Path) -> None:
    secret = "v030-sink-move"
    repo, roe_path, db_path = _setup_sqli_mission(tmp_path, secret)

    # Move the vulnerable f-string SQLi out of find_user() into a brand-new _exec_raw() helper
    (repo / "service.py").write_text(
        "def _exec_raw(cur, uid):\n"
        "    return cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n\n"
        "def find_user(cur, uid):\n"
        "    return _exec_raw(cur, uid)\n",
        encoding="utf-8",
    )

    res = resume_mission(
        roe_path=roe_path,
        db_path=db_path,
        target_repo=repo,
        hmac_key=secret,
        verify_cmd=[
            sys.executable,
            "-c",
            'import os; print(f"JAMIE_VERIFIED:{os.environ[\'JAMIE_FINDING_ID\']}:{os.environ[\'JAMIE_VERIFY_NONCE\']}")',
        ],
    )
    assert res.findings_verified == 1
    assert res.findings_patched == 1
    # Replay MUST fail closed because the SQLi sink moved to a new helper function!
    assert res.findings_replay_blocked == 0
    assert res.findings_closed == 0
    assert res.findings_awaiting_evidence == 1

    # Verify honest verification_level separation: --verify-cmd is command_attested, NOT oracle_verified
    bb = Blackboard(db_path)
    try:
        evs = [
            ev
            for ev in bb.list_events(mission_id="m-v030-c2")
            if ev.event_type == EventType.ORACLE_PASSED and ev.actor == "oracle.verification"
        ]
        assert len(evs) == 1
        assert evs[0].payload["verification_level"] == "command_attested"
    finally:
        bb.close()


def test_builtin_oracle_predicate_reports_oracle_verified_level(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "v.db")
    try:
        vault = SecretsVault(mission_id="m-lvl", blackboard=bb)
        ref = vault.register("row", "CANARY-XYZ")
        verdict = evaluate_canary_row("response has CANARY-XYZ", canary_ref=ref, vault=vault)
        assert verdict.verified is True
        assert verdict.verification_level == "oracle_verified"
    finally:
        bb.close()
