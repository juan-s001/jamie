"""Tests for cryptographic per-finding JAMIE_VERIFY_NONCE attestation & verifier SHA-256 provenance."""

from __future__ import annotations

import hashlib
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
from jamie.core.schemas import CheckpointAction, EventType
from jamie.policy.roe import sign_roe_hmac
from jamie.runtime.runner import resume_mission, run_mission


def _setup_mission(tmp_path: Path, secret: str) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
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
        "mission_id": "m-attest-test",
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
        mgr = CheckpointManager(bb, mission_id="m-attest-test", require_signed_approvals=True)
        router = MultiChannelApprovalRouter(mgr, channel_secrets={"human": secret})
        for idx, cp in enumerate(mgr.list_checkpoints(pending_only=True)):
            tok = sign_approval_token(
                SignedApprovalToken(
                    channel="human",
                    checkpoint_id=cp.checkpoint_id,
                    action=CheckpointAction.APPROVE,
                    actor="alice",
                    nonce=f"cp4-att-{idx}",
                ),
                secret,
            )
            router.process_approval(tok)
    finally:
        bb.close()

    return repo, roe_path, db_path


@pytest.mark.parametrize(
    "noop_cmd",
    [
        [sys.executable, "-c", "pass"],
        [sys.executable, "-c", "print('ok')"],
        [sys.executable, "-c", "import sys; sys.exit(0)"],
        [sys.executable, "-c", "print('JAMIE_VERIFIED:wrong-id:wrong-nonce')"],
    ],
)
def test_noop_and_forged_verifier_commands_fail_closed(tmp_path: Path, noop_cmd: list[str]) -> None:
    secret = "v022-noop-secret"
    repo, roe_path, db_path = _setup_mission(tmp_path, secret)

    res = resume_mission(
        roe_path=roe_path,
        db_path=db_path,
        target_repo=repo,
        hmac_key=secret,
        verify_cmd=noop_cmd,
    )
    assert res.findings_processed == 1
    assert res.findings_verified == 0
    assert res.findings_aborted == 1


def test_real_verifier_script_attestation_and_sha256_provenance_in_mac_audit(tmp_path: Path) -> None:
    secret = "v022-prov-secret"
    repo, roe_path, db_path = _setup_mission(tmp_path, secret)

    verifier = tmp_path / "repro_verifier.py"
    verifier.write_text(
        "import os, sys\n"
        "fid = os.environ['JAMIE_FINDING_ID']\n"
        "nonce = os.environ['JAMIE_VERIFY_NONCE']\n"
        "print(f'JAMIE_VERIFIED:{fid}:{nonce}')\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    expected_script_sha = hashlib.sha256(verifier.read_bytes()).hexdigest()

    res = resume_mission(
        roe_path=roe_path,
        db_path=db_path,
        target_repo=repo,
        hmac_key=secret,
        verify_cmd=[sys.executable, str(verifier)],
    )
    assert res.findings_verified == 1
    assert res.findings_aborted == 0

    bb = Blackboard(db_path)
    try:
        bb.verify_chain(hmac_key=secret)
        passed_evs = [
            ev
            for ev in bb.list_events(mission_id="m-attest-test")
            if ev.event_type == EventType.ORACLE_PASSED and ev.actor == "oracle.verification"
        ]
        assert len(passed_evs) == 1
        payload = passed_evs[0].payload
        assert payload["nonce_attested"] is True
        assert payload["verifier_script_sha256"] == expected_script_sha
        assert isinstance(payload["verifier_cmd_sha256"], str) and len(payload["verifier_cmd_sha256"]) == 64
    finally:
        bb.close()
