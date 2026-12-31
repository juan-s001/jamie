"""Minimal stdlib HTTP lab service with seeded web/logic vulnerabilities for Jamie's closed-loop oracles.

Seeded endpoints (all pure stdlib, strictly loopback-scoped):
1. `GET /api/records/<id>`       — CWE-639 IDOR (missing owner check; verified by `cross_identity_differential`)
2. `GET /api/admin/export`       — CWE-862 Missing Auth (leaks seeded `canary_row`; verified by `canary_row`)
3. `GET /api/webhook/preview`    — CWE-918 Unvalidated Loopback Callback (missing allowlist; verified by `oob_canary`)
4. `POST /api/records`           — CWE-862 Missing Auth on state-mutating POST (exercises CP-2 + non-GET)
"""

from __future__ import annotations

import http.client
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

# Identity header map for local lab fixtures (vulnerable version has no real auth enforcement)
_LAB_IDENTITIES: dict[str, str] = {
    "token-user-a": "user_a",
    "token-user-b": "user_b",
    "token-admin": "admin",
}

ALLOWED_CALLBACK_PATHS: frozenset[str] = frozenset({"/cb/approved"})


def _check_record_owner(_caller: str | None, _record: dict[str, Any]) -> bool:
    """Seeded Vuln 1 (CWE-639): returns True without checking record ownership."""
    return True


def _check_admin_access(_caller: str | None) -> bool:
    """Seeded Vuln 2 (CWE-862): returns True without checking admin role."""
    return True


def _is_allowed_callback_path(_path: str) -> bool:
    """Seeded Vuln 3 (CWE-918): returns True without enforcing ALLOWED_CALLBACK_PATHS."""
    return True


def _check_create_auth(_caller: str | None) -> bool:
    """Seeded Vuln 4 (CWE-862): returns True on POST /api/records without authentication."""
    return True


def make_lab_server(
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    canary_row_value: str | None = None,
) -> ThreadingHTTPServer:
    """Create the stdlib HTTP lab service exposing `/health` and seeded vulnerable endpoints."""
    canary_val = canary_row_value or os.environ.get("JAMIE_LAB_CANARY_ROW", "CANARY-ROW-LAB-001")
    records: dict[str, dict[str, Any]] = {
        "1": {"id": "1", "owner": "user_a", "title": "Sample Record A", "secret_note": "USER-A-PRIVATE-DATA"},
        "2": {"id": "2", "owner": "user_b", "title": "Sample Record B", "secret_note": "USER-B-PRIVATE-DATA"},
    }

    class _Handler(BaseHTTPRequestHandler):
        def _resolve_caller(self) -> str | None:
            ident = self.headers.get("X-Lab-Identity", "")
            return _LAB_IDENTITIES.get(ident)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            caller = self._resolve_caller()

            if path == "/health":
                self._send_json(200, {"status": "ok"})
                return

            if path.startswith("/api/records/"):
                rec_id = path[len("/api/records/") :].strip("/")
                record = records.get(rec_id)
                if record is None:
                    self._send_json(404, {"error": "not_found"})
                    return
                if not _check_record_owner(caller, record):
                    self._send_json(403, {"error": "forbidden"})
                    return
                self._send_json(200, record)
                return

            if path == "/api/admin/export":
                if not _check_admin_access(caller):
                    self._send_json(403, {"error": "admin_required"})
                    return
                self._send_json(200, {"canary_row": canary_val, "records": list(records.values())})
                return

            if path == "/api/webhook/preview":
                qs = parse_qs(parsed.query)
                cb_raw = (qs.get("callback") or [""])[0]
                cb_parsed = urlparse(cb_raw)
                # Strictly loopback-only in lab so it can never reach external hosts
                if cb_parsed.scheme != "http" or cb_parsed.hostname != "127.0.0.1" or cb_parsed.port is None:
                    self._send_json(400, {"error": "invalid_callback"})
                    return
                cb_path = cb_parsed.path or "/"
                if not _is_allowed_callback_path(cb_path):
                    self._send_json(403, {"error": "callback_not_allowed"})
                    return
                conn = http.client.HTTPConnection("127.0.0.1", cb_parsed.port, timeout=2.0)
                try:
                    conn.request("GET", cb_path)
                    resp = conn.getresponse()
                    resp.read()
                    self._send_json(200, {"callback_status": resp.status})
                finally:
                    conn.close()
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            caller = self._resolve_caller()
            if parsed.path == "/api/records":
                if not _check_create_auth(caller):
                    self._send_json(401, {"error": "auth_required"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(min(length, 4096)).decode("utf-8", errors="replace")
                body = json.loads(raw) if raw.strip() else {}
                new_id = str(len(records) + 1)
                records[new_id] = {
                    "id": new_id,
                    "owner": caller or str(body.get("owner", "anonymous")),
                    "title": str(body.get("title", "Untitled")),
                }
                self._send_json(201, records[new_id])
                return
            self._send_json(404, {"error": "not_found"})

        def _send_json(self, code: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    return ThreadingHTTPServer((host, port), _Handler)


if __name__ == "__main__":
    listen_host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    listen_port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
    srv = make_lab_server(listen_host, listen_port)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
