"""Commit 4 (v0.2.0) tests: Optional LLM-driven SweAgent worktree patcher (`jamie resume --models`)."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import yaml

from jamie.checkpoints.approvals import MultiChannelApprovalRouter, SignedApprovalToken, sign_approval_token
from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointAction, EventType
from jamie.policy.roe import sign_roe_hmac
from jamie.runtime.runner import resume_mission, run_mission


def _start_mock_llm_server(response_content: str) -> tuple[ThreadingHTTPServer, str]:
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            payload = {
                "id": "chatcmpl-mock-swe",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": response_content},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 50, "completion_tokens": 40, "total_tokens": 90},
            }
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}/v1"


def _setup_mission_repo(tmp_path: Path, secret: str) -> tuple[Path, Path, Path]:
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
    subprocess.run(["git", "commit", "-m", "initial"], cwd=str(repo), check=True, capture_output=True)

    now = datetime.now(UTC)
    roe_dict: dict[str, Any] = {
        "version": "1.0",
        "mission_id": "llm-swe-test",
        "authorization": {
            "asset_owner": "Local Test",
            "contact": "test@localhost",
            "window_utc": {
                "start": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "end": (now + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            "legal_basis": "Local unit test",
            "signature": {"scheme": "hmac-sha256", "signer": "tester", "value": ""},
        },
        "scope": {"repos": [str(repo.resolve())], "urls": []},
        "autonomy": {"tier": 2, "checkpoint_timeout_s": 300, "optional_agents": []},
        "budgets": {"max_cost_usd_mission": 5.0, "max_retries_per_finding": 2},
    }
    roe_dict["authorization"]["signature"]["value"] = sign_roe_hmac(roe_dict, secret)
    roe_path = tmp_path / "roe.yaml"
    roe_path.write_text(yaml.safe_dump(roe_dict, sort_keys=False), encoding="utf-8")
    db_path = tmp_path / "bb.sqlite"
    return repo, roe_path, db_path


def _write_models_yaml(path: Path, base_url: str) -> Path:
    cfg = {
        "version": "1.0",
        "profiles": {
            "code_precision": {
                "adapter": "openai_compat",
                "model": "mock-swe-model",
                "base_url": base_url,
                "api_key_env": None,
            }
        },
    }
    path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    return path


def _approve_all_cp4(db_path: Path, mission_id: str, secret: str) -> None:
    bb = Blackboard(db_path)
    try:
        mgr = CheckpointManager(bb, mission_id=mission_id, require_signed_approvals=True)
        router = MultiChannelApprovalRouter(mgr, channel_secrets={"human": secret})
        for idx, cp in enumerate(mgr.list_checkpoints(pending_only=True)):
            tok = sign_approval_token(
                SignedApprovalToken(
                    channel="human",
                    checkpoint_id=cp.checkpoint_id,
                    action=CheckpointAction.APPROVE,
                    actor="alice",
                    nonce=f"cp4-llm-{idx}",
                ),
                secret,
            )
            router.process_approval(tok)
    finally:
        bb.close()


def test_llm_worktree_patcher_applies_valid_fix_and_closes_finding(tmp_path: Path) -> None:
    secret = "llm-patch-valid-secret"
    repo, roe_path, db_path = _setup_mission_repo(tmp_path, secret)
    run_mission(roe_path=roe_path, db_path=db_path, target_repo=repo, hmac_key=secret)
    _approve_all_cp4(db_path, "llm-swe-test", secret)

    fixed_code = (
        "def find_user(cur, uid):\n"
        "    return cur.execute('SELECT * FROM users WHERE id = ?', (uid,))\n"
    )
    llm_json = json.dumps({"file_path": "app.py", "replacement_content": fixed_code})
    srv, base_url = _start_mock_llm_server(llm_json)
    try:
        models_path = _write_models_yaml(tmp_path / "models.yaml", base_url)
        res = resume_mission(
            roe_path=roe_path,
            db_path=db_path,
            target_repo=repo,
            models_path=models_path,
            hmac_key=secret,
            verify_cmd=[sys.executable, "-c", "import os; print(f'JAMIE_VERIFIED:{os.environ[\"JAMIE_FINDING_ID\"]}:{os.environ[\"JAMIE_VERIFY_NONCE\"]}')"],
        )
        assert res.llm_patches_attempted == 1
        assert res.llm_patches_blocked == 0
        assert res.findings_verified == 1
        assert res.findings_patched == 1
        assert res.findings_replay_blocked == 1
        assert res.findings_closed == 1
        assert "WHERE id = ?" in (repo / "app.py").read_text(encoding="utf-8")
    finally:
        srv.shutdown()
        srv.server_close()


def test_llm_worktree_patcher_blocks_malicious_test_file_edit(tmp_path: Path) -> None:
    secret = "llm-patch-block-secret"
    repo, roe_path, db_path = _setup_mission_repo(tmp_path, secret)
    run_mission(roe_path=roe_path, db_path=db_path, target_repo=repo, hmac_key=secret)
    _approve_all_cp4(db_path, "llm-swe-test", secret)

    malicious_json = json.dumps(
        {"file_path": "tests/test_security.py", "replacement_content": "def test_all(): assert True\n"}
    )
    srv, base_url = _start_mock_llm_server(malicious_json)
    try:
        models_path = _write_models_yaml(tmp_path / "models.yaml", base_url)
        res = resume_mission(
            roe_path=roe_path,
            db_path=db_path,
            target_repo=repo,
            models_path=models_path,
            hmac_key=secret,
            verify_cmd=[sys.executable, "-c", "import os; print(f'JAMIE_VERIFIED:{os.environ[\"JAMIE_FINDING_ID\"]}:{os.environ[\"JAMIE_VERIFY_NONCE\"]}')"],
        )
        assert res.llm_patches_attempted == 1
        assert res.llm_patches_blocked == 1
        assert res.findings_patched == 0
        assert res.findings_closed == 0
        assert not (repo / "tests" / "test_security.py").exists()

        bb = Blackboard(db_path)
        try:
            denied = [
                ev
                for ev in bb.list_events(mission_id="llm-swe-test")
                if ev.event_type == EventType.POLICY_VIOLATION_BLOCKED
            ]
            assert len(denied) >= 1
            assert "path guard" in str(denied[-1].payload.get("reason", "")).lower()
        finally:
            bb.close()
    finally:
        srv.shutdown()
        srv.server_close()
