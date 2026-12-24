"""Optional external ARTEX HTTP service adapter (strict process/HTTP boundary, zero AGPL code copied)."""

from __future__ import annotations

import http.client
import json
import uuid
from typing import Any
from urllib.parse import urlparse

from jamie.core.schemas import Candidate, StrictModel
from jamie.policy.egress import validate_egress_target


class ArtexConfig(StrictModel):
    base_url: str
    allowed_hosts: list[str] = ["127.0.0.1", "localhost"]
    allow_loopback: bool = True
    timeout_s: int = 30


class ARTEXAdapter:
    """Client adapter for an externally hosted ARTEX service (no AGPL code linked or copied)."""

    def __init__(self, config: ArtexConfig) -> None:
        self._config = config

    def fetch_candidates(self, *, asset_id: str, path: str = "/api/v1/findings") -> list[Candidate]:
        """Fetch external findings over HTTP from an allowlisted ARTEX endpoint and map to Candidates."""
        full_url = f"{self._config.base_url.rstrip('/')}/{path.lstrip('/')}"
        norm_host, _ = validate_egress_target(
            full_url,
            allowed_hosts=frozenset(self._config.allowed_hosts),
            allow_loopback=self._config.allow_loopback,
        )
        parsed = urlparse(full_url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(norm_host, port, timeout=self._config.timeout_s)
        try:
            conn.request("GET", parsed.path or "/")
            resp = conn.getresponse()
            if resp.status != 200:
                raise RuntimeError(f"ARTEX service returned HTTP {resp.status}")
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        finally:
            conn.close()

        raw_items: list[dict[str, Any]] = payload.get("findings", []) if isinstance(payload, dict) else []
        return [self.to_candidate(item, asset_id=asset_id) for item in raw_items]

    @staticmethod
    def to_candidate(item: dict[str, Any], *, asset_id: str) -> Candidate:
        cwe = str(item.get("cwe", "CWE-200"))
        if not cwe.startswith("CWE-"):
            cwe = "CWE-200"
        return Candidate(
            finding_id=str(item.get("id") or f"artex-{uuid.uuid4().hex[:8]}"),
            asset_id=asset_id,
            sink_symbol=str(item.get("symbol", "external_sink")),
            file_path=str(item.get("file_path", "external/unknown")),
            cwe=cwe,
            title=str(item.get("title", "External ARTEX finding")),
            source_tool="artex_external",
            line_number=max(1, int(item.get("line_number", 1))),
            severity=str(item.get("severity", "medium")).lower(),
            summary=str(item.get("summary", "")),
        )
