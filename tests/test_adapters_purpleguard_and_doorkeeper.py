"""Unit tests for v0.2.0 Commit 2: PurpleGuard subprocess adapter and Doorkeeper HTTP adapter."""

from __future__ import annotations

import http.server
import json
import subprocess
import threading
from pathlib import Path
from unittest import mock

import pytest

from jamie.adapters.doorkeeper import DoorkeeperClient
from jamie.adapters.purpleguard import PurpleGuardAdapter, PurpleGuardNotInstalledError
from jamie.policy.egress import EgressBlockedError


def test_purpleguard_adapter_parses_json_findings_and_falls_back_when_missing(tmp_path: Path) -> None:
    app_file = tmp_path / "svc.py"
    app_file.write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")

    fake_json = json.dumps(
        {
            "findings": [
                {
                    "file": str(app_file),
                    "line": 2,
                    "rule_id": "PG-PY-EVAL",
                    "cwe": "CWE-94",
                    "severity": "critical",
                    "message": "Dynamic eval() detected by PurpleGuard",
                }
            ]
        }
    )
    adapter = PurpleGuardAdapter(executable="purpleguard")

    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/purpleguard"),
        mock.patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(["purpleguard"], 0, stdout=fake_json, stderr=""),
        ),
    ):
        findings, backend = adapter.scan_with_fallback(tmp_path)
        assert backend == "purpleguard"
        assert len(findings) == 1
        assert findings[0].cwe == "CWE-94"
        assert findings[0].file_path == "svc.py"
        assert findings[0].line_number == 2

    # When purpleguard is NOT installed, scan() raises and scan_with_fallback() uses builtin AST SAST
    with mock.patch("shutil.which", return_value=None):
        with pytest.raises(PurpleGuardNotInstalledError):
            adapter.scan(tmp_path)
        fb_findings, fb_backend = adapter.scan_with_fallback(tmp_path)
        assert fb_backend == "builtin"
        assert any(f.cwe == "CWE-94" for f in fb_findings)


def test_doorkeeper_client_enforces_gateway_verdict_and_fails_closed_when_unreachable() -> None:
    class _StubDoorkeeper(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            url = req.get("url", "")
            allowed = "allowed.example.com" in url
            body = json.dumps(
                {"allowed": allowed, "reason": "ok" if allowed else "host_denied"}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubDoorkeeper)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        client = DoorkeeperClient(base_url=f"http://127.0.0.1:{port}", allowed_hosts={"api.openai.com"})
        ok, backend = client.check_egress("https://allowed.example.com/v1")
        assert ok is True and backend == "doorkeeper"

        with pytest.raises(EgressBlockedError, match="Doorkeeper blocked"):
            client.check_egress("https://blocked.example.com/steal")
    finally:
        srv.shutdown()
        srv.server_close()

    # Unreachable Doorkeeper -> fails closed via Jamie's built-in EgressGuard
    offline = DoorkeeperClient(base_url=f"http://127.0.0.1:{port}", allowed_hosts={"api.openai.com"})
    with pytest.raises(EgressBlockedError):
        offline.check_egress("http://169.254.169.254/latest/meta-data/")
