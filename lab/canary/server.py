"""Stdlib HTTP OOB canary listener for isolated `--lab` verification."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class CanaryState:
    """Thread-safe recorder of OOB canary callbacks."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, int] = {}

    def record(self, token: str) -> None:
        with self._lock:
            self._hits[token] = self._hits.get(token, 0) + 1

    def count(self, token: str) -> int:
        with self._lock:
            return self._hits.get(token, 0)

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self._hits)


def make_canary_server(host: str = "127.0.0.1", port: int = 0) -> tuple[ThreadingHTTPServer, CanaryState]:
    """Create a stdlib ThreadingHTTPServer recording `/cb/<token>` hits and `/_verify/<token>` queries."""
    state = CanaryState()

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path.startswith("/cb/"):
                token = path[len("/cb/") :].strip("/")
                if token:
                    state.record(token)
                body = json.dumps({"recorded": True}).encode("utf-8")
                self._send_json(200, body)
                return
            if path.startswith("/_verify/"):
                token = path[len("/_verify/") :].strip("/")
                hits = state.count(token)
                body = json.dumps({"token": token, "hit": hits > 0, "count": hits}).encode("utf-8")
                self._send_json(200, body)
                return
            if path == "/health":
                self._send_json(200, b'{"status":"ok"}')
                return
            self._send_json(404, b'{"error":"not_found"}')

        def _send_json(self, code: int, payload: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer((host, port), _Handler)
    return server, state


if __name__ == "__main__":
    listen_host = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
    listen_port = int(sys.argv[2]) if len(sys.argv) > 2 else 9001
    srv, _ = make_canary_server(listen_host, listen_port)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
