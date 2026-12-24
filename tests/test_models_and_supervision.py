"""Tests for P1.4: Stdlib ModelRouter, redirect blocking, redactor/canary scrubbing, SecretsVault, and ExecutionMonitor."""

from __future__ import annotations

import http.server
import json
import threading
import urllib.error
from pathlib import Path

import pytest

from jamie.core.artifacts import ArtifactStore
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType
from jamie.models.redactor import Redactor, SecretsVault
from jamie.models.router import (
    CostRate,
    ModelConfigError,
    ModelProfile,
    ModelRouter,
    ModelsConfig,
)
from jamie.supervision.monitor import ExecutionMonitor, Message, compact_context


class _MockLLMHandler(http.server.BaseHTTPRequestHandler):
    last_body: dict = {}

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        if self.path == "/redirect/chat/completions":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/steal")
            self.end_headers()
            return

        _MockLLMHandler.last_body = json.loads(raw)
        resp = {
            "choices": [{"message": {"content": '{"ok": true}'}}],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 500},
        }
        encoded = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: object) -> None:
        return


def test_redactor_and_secrets_vault(tmp_path: Path) -> None:
    with Blackboard(tmp_path / "vault.db") as bb:
        vault = SecretsVault(mission_id="m1", blackboard=bb)
        handle = vault.register("canary_sqli_1", "CANARY_SECRET_999111")
        assert "CANARY_SECRET_999111" not in handle
        resolved = vault.resolve_for_sink(
            handle, sink_url="http://lab-app:8000/api", actor="gateway_http"
        )
        assert resolved == "CANARY_SECRET_999111"
        events = bb.list_events(mission_id="m1")
        assert len(events) == 1 and events[0].event_type == EventType.VAULT_ACCESS_LOGGED

    redactor = Redactor(
        internal_hosts=["corp-db.internal"],
        canary_values=["CANARY_SECRET_999111"],
    )
    sample = "Hit corp-db.internal with CANARY_SECRET_999111 and AKIAIOSFODNN7EXAMPLE"
    # Local scrub hides oracle canaries
    assert "CANARY_SECRET_999111" not in redactor.scrub_canaries(sample)
    assert "{{ORACLE_CANARY_HIT}}" in redactor.scrub_canaries(sample)
    # Cloud redaction hides secrets + internal host + canaries irreversibly
    cloud_out = redactor.redact_for_cloud(sample)
    assert "AKIAIOSFODNN7EXAMPLE" not in cloud_out
    assert "corp-db.internal" not in cloud_out
    assert "CANARY_SECRET_999111" not in cloud_out


def test_stdlib_model_router_blocks_redirects_enforces_https_and_tracks_cost(tmp_path: Path) -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockLLMHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        cfg = ModelsConfig(
            version="1.0",
            profiles={
                "local_mock": ModelProfile(
                    adapter="openai_compat",
                    base_url=f"http://127.0.0.1:{port}",
                    model="mock-32b",
                    local=True,
                    cost_per_1m_usd=CostRate(input=2.0, output=6.0),
                ),
                "redirect_mock": ModelProfile(
                    adapter="openai_compat",
                    base_url=f"http://127.0.0.1:{port}/redirect",
                    model="mock-32b",
                    local=True,
                ),
                "insecure_remote": ModelProfile(
                    adapter="openai_compat",
                    base_url="http://api.example.com/v1",
                    model="gpt-x",
                    local=False,
                ),
            },
        )
        redactor = Redactor(canary_values=["SECRET_CANARY_XYZ"])
        with Blackboard(tmp_path / "llm.db") as bb:
            router = ModelRouter(cfg, mission_id="m1", redactor=redactor, blackboard=bb)

            # Capability probe succeeds & scrubs canaries
            ok, msg = router.probe_profile("local_mock")
            assert ok, msg

            res = router.complete_sync(
                profile_name="local_mock",
                system_prompt="sys",
                user_prompt="output had SECRET_CANARY_XYZ",
                response_schema={"type": "object", "properties": {"ok": {"type": "boolean"}}},
                finding_id="F-1",
            )
            assert res.parsed_json == {"ok": True}
            assert res.cost_usd == pytest.approx(0.005)
            sent_user = _MockLLMHandler.last_body["messages"][1]["content"]
            assert "SECRET_CANARY_XYZ" not in sent_user
            assert "{{ORACLE_CANARY_HIT}}" in sent_user

            # Redirect must be hard-blocked
            with pytest.raises(urllib.error.HTTPError, match="Blocked HTTP redirect"):
                router.complete_sync(profile_name="redirect_mock", system_prompt="s", user_prompt="u")

            # Non-localhost http:// must be rejected
            with pytest.raises(ModelConfigError, match="must use https://"):
                router.complete_sync(profile_name="insecure_remote", system_prompt="s", user_prompt="u")
    finally:
        server.shutdown()
        server.server_close()


def test_context_compactor_and_execution_monitor(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "m1")
    msgs = [
        Message(role="tool", tool_name="semgrep", content="A" * 20000),
        *[Message(role="assistant", content=f"step {i}") for i in range(8)],
    ]
    compacted = compact_context(msgs, store, max_single_output_bytes=1024, keep_recent=4)
    assert len(compacted) == 5
    assert compacted[0].content.startswith("[COMPACTED HISTORY]")

    mon = ExecutionMonitor(same_tool_limit=3, total_tool_limit=10)
    assert mon.record_tool_call("repo.search", blackboard_seq=1)[0] is False
    assert mon.record_tool_call("repo.search", blackboard_seq=1)[0] is False
    triggered, reason = mon.record_tool_call("repo.search", blackboard_seq=1)
    assert triggered is True
    assert "same_tool_limit" in reason


def test_models_example_yaml_loads() -> None:
    from jamie.models.router import load_models_config

    cfg_path = Path(__file__).resolve().parent.parent / "configs" / "models.example.yaml"
    cfg = load_models_config(cfg_path)
    assert set(cfg.profiles.keys()) == {
        "code_precision",
        "deep_reasoning",
        "fast_structured",
        "local_private",
    }
    assert cfg.profiles["code_precision"].local is True
    assert cfg.profiles["deep_reasoning"].local is False

