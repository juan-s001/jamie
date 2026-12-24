"""Minimal stdlib HTTP demo service for Jamie's local sandbox smoke tests."""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def make_lab_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """Create a minimal stdlib HTTP service exposing `/health` and `/api/records/<id>`."""
    records: dict[str, dict[str, Any]] = {
        "1": {"id": "1", "owner": "user_a", "title": "Sample Record A"},
        "2": {"id": "2", "owner": "user_b", "title": "Sample Record B"},
    }

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json(200, {"status": "ok"})
                return
            if path.startswith("/api/records/"):
                rec_id = path[len("/api/records/") :].strip("/")
                record = records.get(rec_id)
                if record is None:
                    self._send_json(404, {"error": "not_found"})
                    return
                self._send_json(200, record)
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
    listen_host = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
    listen_port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
    srv = make_lab_server(listen_host, listen_port)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
