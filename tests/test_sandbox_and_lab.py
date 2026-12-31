"""Tests for hardened SandboxBroker, lab canary server, gateway-http client, and roe.lab.yaml."""

from __future__ import annotations

import importlib.util
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from jamie.policy.roe import load_roe
from jamie.sandbox.broker import SandboxBroker, SandboxError, SandboxLimits, build_docker_run_args

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_build_docker_run_args_enforces_hardening_and_pinned_images() -> None:
    args = build_docker_run_args(
        image="python:3.12-slim",
        command=["python3", "-c", "print('ok')"],
        network="none",
        limits=SandboxLimits(cpus="0.5", memory_mb=256, pids_limit=64, user="1000:1000"),
    )
    assert args[:3] == ["docker", "run", "--rm"]
    assert "--network" in args and args[args.index("--network") + 1] == "none"
    assert "--cap-drop" in args and args[args.index("--cap-drop") + 1] == "ALL"
    assert "--security-opt" in args and "no-new-privileges:true" in args
    assert "--read-only" in args
    assert "--pids-limit" in args and args[args.index("--pids-limit") + 1] == "64"
    assert "--user" in args and args[args.index("--user") + 1] == "1000:1000"

    with pytest.raises(SandboxError):
        build_docker_run_args(image="python:latest", command=["true"])
    with pytest.raises(SandboxError):
        build_docker_run_args(image="python:3.12-slim", command=["true"], network="bad;name")
    with pytest.raises(SandboxError):
        build_docker_run_args(image="python:3.12-slim", command=["true"], env={"bad-key": "1"})


def test_lab_canary_server_and_gateway_http_client() -> None:
    canary_mod = _load_module("lab_canary_server", REPO_ROOT / "lab" / "canary" / "server.py")
    gw_mod = _load_module("lab_gateway_client", REPO_ROOT / "lab" / "gateway_http" / "client.py")

    server, state = canary_mod.make_canary_server("127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        before = gw_mod.execute_request({"method": "GET", "url": f"http://127.0.0.1:{port}/_verify/tok123"})
        assert before["status"] == 200
        assert json.loads(before["body"])["hit"] is False

        cb = gw_mod.execute_request({"method": "GET", "url": f"http://127.0.0.1:{port}/cb/tok123"})
        assert cb["status"] == 200
        assert state.count("tok123") == 1

        after = gw_mod.execute_request({"method": "GET", "url": f"http://127.0.0.1:{port}/_verify/tok123"})
        assert json.loads(after["body"])["hit"] is True
        assert json.loads(after["body"])["count"] == 1
    finally:
        server.shutdown()
        server.server_close()


def test_gateway_http_blocks_redirects() -> None:
    gw_mod = _load_module("lab_gateway_client_redir", REPO_ROOT / "lab" / "gateway_http" / "client.py")

    class _RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9999/other")
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = gw_mod.execute_request({"method": "GET", "url": f"http://127.0.0.1:{port}/start"})
        assert res["status"] == 302
    finally:
        server.shutdown()
        server.server_close()


def test_lab_app_stub_and_roe_lab_yaml() -> None:
    app_mod = _load_module("lab_app_stub", REPO_ROOT / "lab" / "app" / "app.py")
    gw_mod = _load_module("lab_gateway_client_app", REPO_ROOT / "lab" / "gateway_http" / "client.py")

    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    assert roe.autonomy.tier == 2
    assert roe.scope.network_mode == "docker_internal"

    server = app_mod.make_lab_server("127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        health = gw_mod.execute_request({"method": "GET", "url": f"http://127.0.0.1:{port}/health"})
        assert health["status"] == 200
        assert json.loads(health["body"])["status"] == "ok"

        rec = gw_mod.execute_request({"method": "GET", "url": f"http://127.0.0.1:{port}/api/records/1"})
        assert rec["status"] == 200
        assert json.loads(rec["body"])["owner"] == "user_a"
    finally:
        server.shutdown()
        server.server_close()


def test_docker_internal_network_lifecycle_when_available() -> None:
    import sys

    if sys.platform == "win32":
        pytest.skip("Docker Linux bridge --internal networks are not supported on Windows containers")
    broker = SandboxBroker()
    if not broker.is_docker_available():
        pytest.skip("Docker daemon not available")

    net_name = f"jamie-test-{uuid.uuid4().hex[:8]}"
    created = broker.create_internal_network(net_name)
    try:
        assert created == net_name
    finally:
        broker.remove_network(net_name)
