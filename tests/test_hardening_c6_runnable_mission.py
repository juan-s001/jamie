"""Regression tests for Commit 6: runnable jamie run CLI loop + live ModelRouter integration."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from jamie.cli.main import main as cli_main
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_jamie_run_executes_deterministic_analysis_and_model_router(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = tmp_path / "sample_service"
    target.mkdir()
    (target / "routes.py").write_text(
        "@app.route('/api/orders')\ndef list_orders():\n    return []\n",
        encoding="utf-8",
    )
    (target / "Dockerfile").write_text("FROM python:latest\n", encoding="utf-8")

    received_prompts: list[str] = []

    class _MockOpenAI(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            received_prompts.append(raw)
            resp_body = json.dumps(
                {
                    "id": "chatcmpl-1",
                    "choices": [{"message": {"role": "assistant", "content": "Add @require_auth to list_orders."}}],
                    "usage": {"prompt_tokens": 40, "completion_tokens": 12},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockOpenAI)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    models_yaml = tmp_path / "models.yaml"
    models_yaml.write_text(
        'version: "1.0"\n'
        "profiles:\n"
        "  fast_structured:\n"
        '    adapter: "openai_compat"\n'
        f'    base_url: "http://127.0.0.1:{port}/v1"\n'
        '    model: "mock-local-coder"\n'
        "    local: true\n"
        '    constrained_decoding: "none"\n'
        "    cost_per_1m_usd: { input: 0.0, output: 0.0 }\n"
        "    timeout_s: { connect: 5, read: 30 }\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "run.db"
    try:
        rc = cli_main(
            [
                "run",
                "--roe",
                str(REPO_ROOT / "configs" / "roe.lab.yaml"),
                "--target",
                str(target),
                "--db",
                str(db_path),
                "--models",
                str(models_yaml),
            ]
        )
        assert rc == 0
        summary = json.loads(capsys.readouterr().out)
        assert summary["candidates_found"] == 1
        assert summary["iac_findings"] >= 2
        assert "/api/orders" in summary["prioritized_endpoints"]
        assert summary["llm_calls"] == 1
        assert summary["status"] == "PAUSED_ON_CHECKPOINT"
        assert len(summary["pending_checkpoints"]) == 1
        assert len(received_prompts) == 1

        with Blackboard(db_path) as bb:
            events = bb.list_events(mission_id=summary["mission_id"])
            types = {ev.event_type for ev in events}
            assert EventType.CANDIDATE_CREATED in types
            assert EventType.LLM_CALL_LOGGED in types
            assert EventType.REMEDIATION_SPEC_CREATED in types
            assert EventType.REVIEW_NOTE_RECORDED in types
            assert EventType.CHECKPOINT_RAISED in types
            assert bb.verify_chain() == summary["audit_chain_events"]
    finally:
        server.shutdown()
        server.server_close()
