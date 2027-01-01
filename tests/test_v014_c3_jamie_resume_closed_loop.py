"""End-to-end tests for jamie resume closed loop using REAL git diff, REAL verifier, REAL re-scan, and dry-run Tier 3."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from jamie.checkpoints.approvals import MultiChannelApprovalRouter, SignedApprovalToken, sign_approval_token
from jamie.checkpoints.manager import CheckpointManager
from jamie.cli.main import main as cli_main
from jamie.core.blackboard import Blackboard, derive_oracle_secret
from jamie.core.schemas import CheckpointAction, CheckpointId
from jamie.defense.active import SignedPlaybook, TelemetrySignal, playbook_sha256, sign_playbook
from jamie.policy.roe import sign_roe_hmac


def _init_git_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=str(repo_dir), check=True, capture_output=True)


def _write_signed_roe(tmp_path: Path, target: Path, secret: str, *, mission_id: str, tier: int = 2) -> Path:
    base_roe = Path(__file__).resolve().parents[1] / "configs" / "roe.lab.yaml"
    roe_dict = yaml.safe_load(base_roe.read_text(encoding="utf-8"))
    roe_dict["mission_id"] = mission_id
    roe_dict["autonomy"]["tier"] = tier
    roe_dict["scope"]["repos"] = [str(target)]
    from datetime import UTC, datetime, timedelta

    _now = datetime.now(UTC)
    roe_dict["authorization"]["window_utc"] = {
        "start": (_now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end": (_now + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    roe_dict["authorization"]["signature"]["scheme"] = "hmac-sha256"
    roe_dict["authorization"]["signature"]["value"] = sign_roe_hmac(roe_dict, secret)
    roe_path = tmp_path / f"roe_{mission_id}.yaml"
    roe_path.write_text(yaml.safe_dump(roe_dict, sort_keys=False), encoding="utf-8")
    return roe_path


def test_full_cli_closed_loop_run_approve_resume_and_audit_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "v014-resume-loop-secret"
    target = tmp_path / "app"
    target.mkdir()
    svc_file = target / "svc.py"
    svc_file.write_text(
        "def run_q(cur, uid):\n    cur.execute(f'SELECT * FROM t WHERE id={uid}')\n",
        encoding="utf-8",
    )
    _init_git_repo(target)

    roe_path = _write_signed_roe(tmp_path, target, secret, mission_id="m-v014-c3", tier=3)
    db_path = tmp_path / "bb.sqlite"
    monkeypatch.setenv("JAMIE_RESUME_KEY", secret)

    # 1. Run mission -> pauses at CP-4
    rc_run = cli_main(
        [
            "run",
            "--roe",
            str(roe_path),
            "--db",
            str(db_path),
            "--target",
            str(target),
            "--hmac-key-env",
            "JAMIE_RESUME_KEY",
        ]
    )
    assert rc_run == 0
    run_out = json.loads(capsys.readouterr().out)
    assert run_out["status"] == "PAUSED_ON_CHECKPOINT"
    assert len(run_out["pending_checkpoints"]) == 1
    cp4_id = run_out["pending_checkpoints"][0]

    # 2. Attempting jamie resume before CP-4 is resolved MUST fail cleanly
    rc_early = cli_main(
        [
            "resume",
            "--roe",
            str(roe_path),
            "--db",
            str(db_path),
            "--target",
            str(target),
            "--hmac-key-env",
            "JAMIE_RESUME_KEY",
        ]
    )
    assert rc_early == 1
    early_err = json.loads(capsys.readouterr().err)
    assert early_err["type"] == "CheckpointError"

    # 3. Signed CP-4 approval via CLI
    rc_cp = cli_main(
        [
            "checkpoints",
            "resolve",
            "--db",
            str(db_path),
            "--mission",
            "m-v014-c3",
            "--id",
            cp4_id,
            "--action",
            "APPROVE",
            "--actor",
            "human:alice",
            "--hmac-key-env",
            "JAMIE_RESUME_KEY",
            "--nonce",
            "cp4-nonce-1",
        ]
    )
    assert rc_cp == 0
    _ = capsys.readouterr()

    # Apply a REAL fix in git (parameterized SQL) so git diff + real AST re-scan verify remediation
    svc_file.write_text(
        "def run_q(cur, uid):\n    cur.execute('SELECT * FROM t WHERE id = ?', (uid,))\n",
        encoding="utf-8",
    )

    # Also raise & sign a Tier 3 CP-5 playbook (CLI has no external executor -> must record DRY_RUN, never ACTIVE)
    pb = sign_playbook(
        SignedPlaybook(
            playbook_id="pb-block-1",
            action="block_ip",
            target="203.0.113.55",
            ttl_s=600,
            rollback_action="unblock_ip",
            signer="sec-ops@example.com",
        ),
        secret,
    )
    signals = [
        TelemetrySignal(source_id="waf-edge", indicator="203.0.113.55", observed_at_utc="2026-12-25T22:00:00Z"),
        TelemetrySignal(source_id="siem-core", indicator="203.0.113.55", observed_at_utc="2026-12-25T22:00:05Z"),
    ]
    bb = Blackboard(db_path, oracle_secret=derive_oracle_secret(secret, "m-v014-c3"))
    try:
        cp_mgr = CheckpointManager(bb, mission_id="m-v014-c3", require_signed_approvals=True)
        cp5 = cp_mgr.raise_checkpoint(
            checkpoint_type=CheckpointId.CP_5,
            summary="Approve Tier 3 IP block",
            metadata={
                "playbook_id": pb.playbook_id,
                "playbook_sha256": playbook_sha256(pb),
                "playbook": pb.model_dump(mode="json"),
                "signals": [s.model_dump(mode="json") for s in signals],
            },
        )
        router = MultiChannelApprovalRouter(cp_mgr, channel_secrets={"human": secret})
        router.process_approval(
            sign_approval_token(
                SignedApprovalToken(
                    channel="human",
                    checkpoint_id=cp5.checkpoint_id,
                    action=CheckpointAction.APPROVE,
                    actor="alice",
                    nonce="cp5-nonce-1",
                ),
                secret,
            )
        )
    finally:
        bb.close()

    # 4. jamie resume with real --verify-cmd + real git diff + real re-scan -> CLOSED (and Tier 3 DRY_RUN)
    rc_res = cli_main(
        [
            "resume",
            "--roe",
            str(roe_path),
            "--db",
            str(db_path),
            "--target",
            str(target),
            "--hmac-key-env",
            "JAMIE_RESUME_KEY",
            "--verify-cmd",
            f"{sys.executable} -c 'import os; print(\"JAMIE_VERIFIED:\" + os.environ[\"JAMIE_FINDING_ID\"] + \":\" + os.environ[\"JAMIE_VERIFY_NONCE\"])'",
        ]
    )
    assert rc_res == 0
    res_out = json.loads(capsys.readouterr().out)
    assert res_out["status"] == "COMPLETED"
    assert res_out["findings_verified"] == 1
    assert res_out["findings_patched"] == 1
    assert res_out["findings_replay_blocked"] == 1
    assert res_out["findings_closed"] == 1
    assert res_out["active_defense_applied"] == 0
    assert res_out["active_defense_dry_runs"] == 1

    # 5. jamie audit verify --hmac-key-env verifies hash chain, key commitment, approval signatures, and oracle MACs
    rc_aud = cli_main(["audit", "verify", "--db", str(db_path), "--hmac-key-env", "JAMIE_RESUME_KEY"])
    assert rc_aud == 0
    aud_out = json.loads(capsys.readouterr().out)
    assert aud_out["valid"] is True
    assert aud_out["oracle_mac_verified"] is True
