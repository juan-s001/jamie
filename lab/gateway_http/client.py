"""Stdlib structured HTTP client for Jamie's gateway-http sidecar (zero redirects)."""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({code})", headers, fp)


def execute_request(spec: dict[str, Any]) -> dict[str, Any]:
    url = str(spec["url"])
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported URL scheme or host: {url!r}")

    method = str(spec.get("method", "GET")).upper()
    headers = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
    raw_body = spec.get("body")
    data = raw_body.encode("utf-8") if isinstance(raw_body, str) else None
    timeout_s = int(spec.get("timeout_s", 15))

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            return {
                "status": int(resp.status),
                "headers": {k: v for k, v in resp.headers.items()},
                "body": resp.read().decode("utf-8", errors="replace"),
            }
    except urllib.error.HTTPError as exc:
        body_bytes = exc.read() if exc.fp is not None else b""
        return {
            "status": int(exc.code),
            "headers": {k: v for k, v in (exc.headers.items() if exc.headers else [])},
            "body": body_bytes.decode("utf-8", errors="replace"),
        }


def main() -> int:
    raw = sys.stdin.read()
    spec = json.loads(raw)
    result = execute_request(spec)
    sys.stdout.write(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
