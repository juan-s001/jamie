"""Irreversible secret redaction, live-vault oracle canary scrubbing, and per-mission SecretsVault (§6.2)."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Any
from urllib.parse import urlparse

from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PEM_BLOCK",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]+?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
        ),
    ),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "AWS_SECRET",
        re.compile(r"""(?i)\b(?:aws_secret_access_key|aws_secret_key)\s*[:=]\s*['"]?[A-Za-z0-9/+=]{40}['"]?"""),
    ),
    ("GITHUB_FINE_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b")),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("SENDGRID_KEY", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}\b")),
    (
        "AZURE_CONN_STR",
        re.compile(
            r"""(?i)\b(?:DefaultEndpointsProtocol=[^;\s]+;)?(?:Endpoint=[^;\s]+;)?(?:AccountName=[^;\s]+;)?(?:SharedAccessKeyName=[^;\s]+;)?(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{20,}(?:;[^\s'"]*)?"""
        ),
    ),
    ("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("URL_CREDENTIALS", re.compile(r"""\b[a-z][a-z0-9+.-]*://[^/\s:@]*:[^/\s@]+@[^\s'"]+""")),
    ("BASIC_AUTH", re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{12,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}\b")),
    (
        "GENERIC_SECRET",
        re.compile(
            r"""(?i)\b(?:password|passwd|pwd|secret|api_key|apikey|api_token|access_token|auth_token)\s*[:=]\s*['"]?[^\s'",;]{6,}['"]?"""
        ),
    ),
    (
        "PRIVATE_IP",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
    (
        "INTERNAL_HOST",
        re.compile(r"(?i)\b[a-z0-9][a-z0-9.-]*\.(?:internal|local|corp|lan|intranet)\b"),
    ),
)

_LOCAL_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


class Redactor:
    """Irreversible secret/hostname redactor + live-vault ground-truth canary scrubber (§6.2)."""

    def __init__(
        self,
        *,
        internal_hosts: list[str] | None = None,
        canary_values: list[str] | None = None,
        vault: SecretsVault | None = None,
    ) -> None:
        self._internal_hosts = [h for h in (internal_hosts or []) if h]
        self._canary_values = [c for c in (canary_values or []) if c]
        self._vault = vault

    @classmethod
    def from_context(
        cls,
        *,
        vault: SecretsVault | None = None,
        scope_urls: list[str] | None = None,
        extra_hosts: list[str] | None = None,
    ) -> Redactor:
        """Build a Redactor automatically wired to a live SecretsVault and RoE internal hosts."""
        hosts: list[str] = list(extra_hosts or [])
        for u in scope_urls or []:
            h = urlparse(u).hostname
            if h and h.lower() not in _LOCAL_HOSTS and h not in hosts:
                hosts.append(h)
        return cls(internal_hosts=hosts, vault=vault)

    def _active_canaries(self) -> list[str]:
        vals = list(self._canary_values)
        if self._vault is not None:
            for secret_val in self._vault.all_secret_values():
                if secret_val and secret_val not in vals:
                    vals.append(secret_val)
        return vals

    def scrub_canaries(self, text: str) -> str:
        """Scrub ground-truth oracle canaries before any evidence enters an LLM context (even local)."""
        out = text
        for canary in self._active_canaries():
            if canary in out:
                out = out.replace(canary, "{{ORACLE_CANARY_HIT}}")
        return out

    def redact_for_cloud(self, text: str) -> str:
        """Irreversibly redact secrets, canaries, and configured internal hostnames before cloud calls."""
        out = self.scrub_canaries(text)
        for label, pattern in _SECRET_PATTERNS:
            out = pattern.sub(f"[REDACTED:{label}]", out)
        for host in self._internal_hosts:
            if host in out:
                out = out.replace(host, "[REDACTED:INTERNAL_HOST]")
        return out


class SecretsVault:
    """Per-mission secrets vault issuing opaque HMAC-salted handles and auditing all accesses."""

    def __init__(
        self,
        *,
        mission_id: str,
        blackboard: Blackboard | None = None,
        salt: bytes | None = None,
    ) -> None:
        self._mission_id = mission_id
        self._bb = blackboard
        self._salt = salt or secrets.token_bytes(32)
        self._values: dict[str, str] = {}
        self._handles: dict[str, str] = {}

    def register(self, ref_name: str, secret_value: str) -> str:
        """Store secret_value under ref_name and return an opaque per-mission HMAC-salted handle."""
        digest = hmac.new(self._salt, ref_name.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        handle = f"{{{{VAULT:{digest}}}}}"
        self._values[handle] = secret_value
        self._handles[ref_name] = handle
        return handle

    def handle_for(self, ref_name: str) -> str:
        return self._handles[ref_name]

    def resolve_for_sink(
        self,
        handle: str,
        *,
        sink_url: str,
        actor: str,
        finding_id: str | None = None,
    ) -> str:
        """Resolve an opaque handle strictly inside the Tool Gateway and record audit event."""
        if handle not in self._values:
            raise KeyError(f"Unknown vault handle: {handle!r}")
        if self._bb is not None:
            self._bb.append_event(
                mission_id=self._mission_id,
                actor=actor,
                event_type=EventType.VAULT_ACCESS_LOGGED,
                payload={"handle": handle, "sink_url": sink_url},
                finding_id=finding_id,
            )
        return self._values[handle]

    def all_secret_values(self) -> list[str]:
        return list(self._values.values())

    def to_metadata(self) -> dict[str, Any]:
        return {"mission_id": self._mission_id, "registered_refs": sorted(self._handles.keys())}
