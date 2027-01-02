"""Local HTTP adapter delegating egress policy checks to Doorkeeper with fail-closed EgressGuard fallback."""

from __future__ import annotations

import http.client
import json
import logging
from urllib.parse import urlparse

from jamie.policy.egress import EgressBlockedError, validate_egress_target

_LOGGER = logging.getLogger(__name__)
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


class DoorkeeperClient:
    """Queries a local Doorkeeper gateway `/v1/check` endpoint; falls back fail-closed to EgressGuard."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:8081",
        allowed_hosts: set[str] | None = None,
        timeout_s: float = 3.0,
    ) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme != "http" or (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
            raise ValueError(f"DoorkeeperClient base_url must be local loopback http://, got {base_url!r}")
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or 8081
        self._allowed_hosts = set(allowed_hosts or set())
        self._timeout_s = timeout_s

    def check_egress(self, target_url: str) -> tuple[bool, str]:
        """Return (True, backend) if allowed, or raise EgressBlockedError (fail-closed on unreachable)."""
        payload = json.dumps({"url": target_url}).encode("utf-8")
        conn = http.client.HTTPConnection(self._host, self._port, timeout=self._timeout_s)
        try:
            conn.request(
                "POST",
                "/v1/check",
                body=payload,
                headers={"Content-Type": "application/json", "Content-Length": str(len(payload))},
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            if resp.status == 200:
                data = json.loads(raw)
                if isinstance(data, dict) and isinstance(data.get("allowed"), bool):
                    if not data["allowed"]:
                        reason = str(data.get("reason") or "denied by Doorkeeper policy")
                        raise EgressBlockedError(f"Doorkeeper blocked egress to {target_url!r}: {reason}")
                    return True, "doorkeeper"
        except EgressBlockedError:
            raise
        except (OSError, http.client.HTTPException, json.JSONDecodeError, ValueError) as exc:
            _LOGGER.warning(
                "Doorkeeper unreachable/invalid response (%s) for %s; falling back to builtin EgressGuard",
                exc,
                target_url,
            )
        finally:
            conn.close()

        # Fail-closed fallback to Jamie's built-in EgressGuard
        validate_egress_target(target_url, allowed_hosts=frozenset(self._allowed_hosts))
        return True, "builtin_fallback"
