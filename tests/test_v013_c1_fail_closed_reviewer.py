"""Regression tests for v0.1.3 Commit 1: fail-closed reviewer, distinct profile, code snippets, and reporting."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from jamie.agents.loader import load_agent_specs
from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.policy.roe import load_roe, sign_roe_hmac
from jamie.reporting.exporter import export_report
from jamie.runtime.runner import _parse_reviewer_response, run_mission

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(
    "raw_output",
    [
        "",
        "   ",
        "Error: 500",
        "I cannot help with that.",
        "The proposed fix is wrong and leaves the SQLi open.",
        '{"concurs": "yes", "comments": ["not a bool"]}',
        '{"comments": ["missing concurs key"]}',
        '{"concurs": false, "comments": ["Incomplete fix"]}',
    ],
)
def test_parse_reviewer_response_fails_closed(raw_output: str) -> None:
    concurs, comments = _parse_reviewer_response(raw_output)
    assert concurs is False
    assert len(comments) >= 1


def test_parse_reviewer_response_accepts_explicit_json_true() -> None:
    concurs, comments = _parse_reviewer_response('```json\n{"concurs": true, "comments": ["Looks good"]}\n```')
    assert concurs is True
    assert comments == ["Looks good"]


def test_reviewer_uses_distinct_default_profile_receives_code_and_surfaces_in_cp4_and_reports(tmp_path: Path) -> None:
    specs = load_agent_specs(REPO_ROOT / "configs")
    assert specs["security_engineer"].model_profile != specs["reviewer_engineer"].model_profile
    assert specs["reviewer_engineer"].model_profile == "code_precision"

    target = tmp_path / "svc"
    target.mkdir()
    (target / "routes.py").write_text(
        "@app.route('/api/orders')\ndef get_orders():\n    return 'ORDER_HANDLER_SENTINEL'\n",
        encoding="utf-8",
    )

    reviewer_prompts: list[str] = []

    class _Server(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            sys_msg = str(body.get("messages", [{}])[0].get("content", ""))
            user_msg = str(body.get("messages", [{}, {}])[1].get("content", ""))

            if "Advisory Reviewer" in sys_msg:
                reviewer_prompts.append(user_msg)
                # Plain-text refusal/rejection without JSON must fail closed to concurs=False
                content = "The proposed fix is wrong and leaves the issue open."
            else:
                content = "Add @require_auth."

            resp = json.dumps(
                {
                    "id": "chat-1",
                    "choices": [{"message": {"role": "assistant", "content": content}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 10},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    models_yaml = tmp_path / "models.yaml"
    models_yaml.write_text(
        'version: "1.0"\n'
        "profiles:\n"
        "  deep_reasoning:\n"
        '    adapter: "openai_compat"\n'
        f'    base_url: "http://127.0.0.1:{port}/v1"\n'
        '    model: "model-deep"\n'
        "    local: true\n"
        '    constrained_decoding: "none"\n'
        "  code_precision:\n"
        '    adapter: "openai_compat"\n'
        f'    base_url: "http://127.0.0.1:{port}/v1"\n'
        '    model: "model-code"\n'
        "    local: true\n"
        '    constrained_decoding: "none"\n'
        "  fast_structured:\n"
        '    adapter: "openai_compat"\n'
        f'    base_url: "http://127.0.0.1:{port}/v1"\n'
        '    model: "model-fast"\n'
        "    local: true\n"
        '    constrained_decoding: "none"\n',
        encoding="utf-8",
    )

    roe_raw = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml").model_dump(mode="json")
    roe_raw["scope"]["repos"] = [str(target)]
    roe_raw["authorization"]["signature"]["value"] = sign_roe_hmac(roe_raw, "c1-secret")
    roe_path = tmp_path / "roe.signed.yaml"
    roe_path.write_text(yaml.safe_dump(roe_raw, sort_keys=False), encoding="utf-8")

    db_path = tmp_path / "c1.db"
    try:
        summary = run_mission(
            roe_path=roe_path,
            db_path=db_path,
            target_repo=target,
            models_path=models_yaml,
            dry_run=False,
            hmac_key="c1-secret",
        )
        # Distinct models used for security_engineer vs reviewer_engineer
        assert summary.models_used_by_role["security_engineer"] == "model-deep"
        assert summary.models_used_by_role["reviewer_engineer"] == "model-code"
        assert summary.models_used_by_role["manager"] == "model-fast"

        # Reviewer actually received the source code snippet
        assert len(reviewer_prompts) == 1
        assert "ORDER_HANDLER_SENTINEL" in reviewer_prompts[0]

        with Blackboard(db_path) as bb:
            cps = CheckpointManager(bb, mission_id=summary.mission_id).list_checkpoints()
            assert len(cps) == 1
            assert "DOES NOT CONCUR" in cps[0].summary
            assert cps[0].metadata["reviewer_concurs"] is False

            md = export_report(bb, mission_id=summary.mission_id, fmt="markdown")
            assert "DOES NOT CONCUR" in md
            sarif = json.loads(export_report(bb, mission_id=summary.mission_id, fmt="sarif"))
            assert sarif["runs"][0]["results"][0]["properties"]["reviewer_concurs"] is False
    finally:
        srv.shutdown()
        srv.server_close()
