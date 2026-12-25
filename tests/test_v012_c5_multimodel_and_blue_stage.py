"""Regression tests for v0.1.2 Commit 5: per-role multi-model routing, real LLM reviewer, and Blue Team stage."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import yaml

from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType
from jamie.policy.roe import load_roe, sign_roe_hmac
from jamie.runtime.runner import run_mission

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_multimodel_per_role_routing_real_reviewer_and_blue_team_stage(tmp_path: Path) -> None:
    target = tmp_path / "svc"
    target.mkdir()
    (target / "routes.py").write_text(
        "@app.route('/api/payments')\ndef list_payments():\n    return []\n",
        encoding="utf-8",
    )

    seen_models: list[str] = []

    class _MultiModelServer(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            model_name = str(body.get("model", ""))
            seen_models.append(model_name)
            sys_msg = str(body.get("messages", [{}])[0].get("content", ""))

            if "Advisory Reviewer" in sys_msg:
                content = json.dumps({"concurs": False, "comments": ["Needs explicit owner check too"]})
            elif "Advisory Manager" in sys_msg:
                content = "One CWE-862 finding awaiting CP-4 review."
            else:
                content = "Add @require_auth decorator."

            resp_body = json.dumps(
                {
                    "id": "chatcmpl-mm",
                    "choices": [{"message": {"role": "assistant", "content": content}}],
                    "usage": {"prompt_tokens": 30, "completion_tokens": 15},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MultiModelServer)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    models_yaml = tmp_path / "models.yaml"
    models_yaml.write_text(
        'version: "1.0"\n'
        "profiles:\n"
        "  deep_reasoning:\n"
        '    adapter: "openai_compat"\n'
        f'    base_url: "http://127.0.0.1:{port}/v1"\n'
        '    model: "deep-model"\n'
        "    local: true\n"
        '    constrained_decoding: "none"\n'
        "    cost_per_1m_usd: { input: 0.0, output: 0.0 }\n"
        "    timeout_s: { connect: 5, read: 30 }\n"
        "  fast_structured:\n"
        '    adapter: "openai_compat"\n'
        f'    base_url: "http://127.0.0.1:{port}/v1"\n'
        '    model: "fast-model"\n'
        "    local: true\n"
        '    constrained_decoding: "none"\n'
        "    cost_per_1m_usd: { input: 0.0, output: 0.0 }\n"
        "    timeout_s: { connect: 5, read: 30 }\n",
        encoding="utf-8",
    )

    roe_raw = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml").model_dump(mode="json")
    roe_raw["scope"]["repos"] = [str(target)]
    roe_raw["authorization"]["signature"]["value"] = sign_roe_hmac(roe_raw, "mm-secret")
    roe_path = tmp_path / "roe.signed.yaml"
    roe_path.write_text(yaml.safe_dump(roe_raw, sort_keys=False), encoding="utf-8")

    db_path = tmp_path / "mm.db"
    try:
        summary = run_mission(
            roe_path=roe_path,
            db_path=db_path,
            target_repo=target,
            models_path=models_yaml,
            dry_run=False,
            hmac_key="mm-secret",
        )
        assert summary.detection_rules_passed >= 1
        assert summary.llm_calls == 3
        assert summary.models_used_by_role["security_engineer"] == "deep-model"
        assert summary.models_used_by_role["reviewer_engineer"] == "deep-model"
        assert summary.models_used_by_role["manager"] == "fast-model"
        assert seen_models == ["deep-model", "deep-model", "fast-model"]

        with Blackboard(db_path) as bb:
            reviews = [
                ev for ev in bb.list_events(mission_id=summary.mission_id)
                if ev.event_type == EventType.REVIEW_NOTE_RECORDED
            ]
            assert len(reviews) == 1
            assert reviews[0].payload["concurs"] is False
            assert "Needs explicit owner check too" in reviews[0].payload["comments"]
    finally:
        server.shutdown()
        server.server_close()
