"""Tests for PR 1 hygiene & hardening: doctor --probe, Doorkeeper fallback warning, Router 5xx retry & fail-closed JSON."""

from __future__ import annotations

import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from jamie.adapters.doorkeeper import DoorkeeperClient
from jamie.cli.main import main as cli_main
from jamie.models.router import ModelProfile, ModelRouter, ModelsConfig


class _FlakyOpenAIServer:
    def __init__(self, responses: list[tuple[int, str]]) -> None:
        self._responses = list(responses)
        self.calls = 0
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                idx = min(parent.calls, len(parent._responses) - 1)
                parent.calls += 1
                status, content = parent._responses[idx]
                if status != 200:
                    body = json.dumps({"error": "transient server error"}).encode("utf-8")
                else:
                    body = json.dumps(
                        {
                            "id": "chatcmpl-test",
                            "object": "chat.completion",
                            "model": "mock-model",
                            "choices": [{"index": 0, "message": {"role": "assistant", "content": content}}],
                            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                        }
                    ).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}/v1"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _FlakyOpenAIServer:
        self._thread.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self._server.shutdown()
        self._server.server_close()


def test_doorkeeper_logs_warning_on_builtin_fallback(caplog: pytest.LogCaptureFixture) -> None:
    from unittest.mock import patch

    # Port 1 is guaranteed unreachable locally
    client = DoorkeeperClient(base_url="http://127.0.0.1:1", allowed_hosts={"api.example.com"}, timeout_s=0.2)
    with patch("jamie.adapters.doorkeeper.validate_egress_target") as mock_validate:
        with caplog.at_level(logging.WARNING, logger="jamie.adapters.doorkeeper"):
            allowed, backend = client.check_egress("https://api.example.com/v1")
    mock_validate.assert_called_once()
    assert allowed is True
    assert backend == "builtin_fallback"
    assert any("falling back to builtin EgressGuard" in rec.message for rec in caplog.records)


def test_router_retries_5xx_and_fails_closed_on_invalid_json() -> None:
    # 503 followed by 200 non-JSON -> retries once, does NOT raise JSONDecodeError, parsed_json is None
    with _FlakyOpenAIServer([(503, ""), (200, "not valid json")]) as srv:
        cfg = ModelsConfig(
            version="1.0",
            profiles={
                "p": ModelProfile(adapter="openai_compat", base_url=srv.base_url, model="mock-model", local=True)
            },
        )
        router = ModelRouter(cfg, mission_id="m-router-hardening")
        res = router.complete_sync(
            profile_name="p",
            system_prompt="Return JSON",
            user_prompt="hi",
            response_schema={"type": "object", "properties": {"ok": {"type": "boolean"}}},
        )
        assert srv.calls == 2
        assert res.parsed_json is None
        assert res.content == "not valid json"


def test_doctor_probe_flag_passes_and_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with _FlakyOpenAIServer([(200, '{"ok": true}')]) as ok_srv:
        models_ok = tmp_path / "models_ok.yaml"
        models_ok.write_text(
            f"""
version: "1.0"
profiles:
  local_ok:
    adapter: openai_compat
    base_url: "{ok_srv.base_url}"
    model: "mock-model"
    local: true
""",
            encoding="utf-8",
        )
        rc = cli_main(["doctor", "--models", str(models_ok), "--probe"])
        assert rc == 0
        data = json.loads(capsys.readouterr().out)
        assert data["models_probe_ok"] is True
        assert data["models_probe"]["local_ok"]["ok"] is True

    with _FlakyOpenAIServer([(200, "not json at all")]) as bad_srv:
        models_bad = tmp_path / "models_bad.yaml"
        models_bad.write_text(
            f"""
version: "1.0"
profiles:
  local_bad:
    adapter: openai_compat
    base_url: "{bad_srv.base_url}"
    model: "mock-model"
    local: true
""",
            encoding="utf-8",
        )
        rc = cli_main(["doctor", "--models", str(models_bad), "--probe"])
        assert rc == 1
        data = json.loads(capsys.readouterr().out)
        assert data["models_probe_ok"] is False
        assert data["models_probe"]["local_bad"]["ok"] is False
