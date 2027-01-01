"""Commit 6 (v0.3.0) tests: Multi-model Red-vs-Skeptic arena with hop validation & honest architectural_risk tagging."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from jamie.graph.context_graph import build_security_context_graph
from jamie.models.redactor import Redactor
from jamie.models.router import ModelRouter, ModelsConfig
from jamie.proactive.arena import run_red_vs_skeptic_arena
from jamie.proactive.chains import evaluate_chain_playbooks, load_chain_playbooks


def _mock_model_server(responses_by_model: dict[str, str]) -> tuple[ThreadingHTTPServer, str]:
    class _H(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8"))
            model_name = str(body.get("model"))
            content = responses_by_model[model_name]
            raw = json.dumps(
                {
                    "id": "cmpl-arena",
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 20, "total_tokens": 40},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}/v1"


def _make_match(tmp_path: Path):
    (tmp_path / "app.py").write_text(
        "@app.post('/api/admin/export')\n"
        "def export(cur, uid):\n"
        "    return cur.execute(f'SELECT * FROM t WHERE id={uid}')\n",
        encoding="utf-8",
    )
    graph = build_security_context_graph(tmp_path)
    pbs = [pb for pb in load_chain_playbooks() if pb.id == "chain-authz-idor-cross-layer"]
    return evaluate_chain_playbooks(graph, pbs, tmp_path)[0]


def test_arena_survives_skeptic_and_rejects_hallucinated_hops(tmp_path: Path) -> None:
    match = _make_match(tmp_path)
    red_valid = json.dumps(
        {
            "title": "Unauthenticated admin export reaches SQL sink",
            "hops": [{"file": "app.py", "line": 3, "reason": "cur.execute without auth"}],
            "recommended_fix": "Require admin auth and parameterize SQL.",
        }
    )
    red_hallucinated = json.dumps(
        {
            "title": "Fake hop",
            "hops": [{"file": "nonexistent.py", "line": 999, "reason": "made up"}],
        }
    )
    skeptic_confirm = json.dumps({"confirmed_risk": True, "rebuttal": "No upstream auth guard visible in slice."})

    srv, base_url = _mock_model_server(
        {
            "red-valid": red_valid,
            "red-halluc": red_hallucinated,
            "skeptic-model": skeptic_confirm,
        }
    )
    try:
        cfg = ModelsConfig.model_validate(
            {
                "version": "1.0",
                "profiles": {
                    "red_ok": {"adapter": "openai_compat", "model": "red-valid", "base_url": base_url},
                    "red_bad": {"adapter": "openai_compat", "model": "red-halluc", "base_url": base_url},
                    "skeptic": {"adapter": "openai_compat", "model": "skeptic-model", "base_url": base_url},
                },
            }
        )
        router = ModelRouter(cfg, mission_id="m-arena", redactor=Redactor())

        v_ok = run_red_vs_skeptic_arena(
            match, repo_root=tmp_path, router=router, redactor=Redactor(), red_profile="red_ok", skeptic_profile="skeptic"
        )
        assert v_ok.status == "SURVIVED_SKEPTIC"
        assert v_ok.verification_level == "architectural_risk"
        assert v_ok.red_model == "red-valid"
        assert v_ok.skeptic_model == "skeptic-model"

        v_bad = run_red_vs_skeptic_arena(
            match, repo_root=tmp_path, router=router, redactor=Redactor(), red_profile="red_bad", skeptic_profile="skeptic"
        )
        assert v_bad.status == "REJECTED_HALLUCINATED_HOP"
        assert v_bad.skeptic_model == ""  # Skeptic was never even called!
    finally:
        srv.shutdown()
        srv.server_close()
