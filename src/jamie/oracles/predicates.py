"""Deterministic verification predicates with opaque SecretsVault canary resolution."""

from __future__ import annotations

import http.client
import json
from urllib.parse import urlparse

from jamie.core.schemas import StrictModel
from jamie.models.redactor import SecretsVault

_ALLOWED_CANARY_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1", "lab-canary"})


class PredicateVerdict(StrictModel):
    predicate_type: str
    verified: bool
    detail: str
    evidence_hash: str | None = None
    verification_level: str | None = None
    verifier_cmd_sha256: str | None = None
    verifier_script_sha256: str | None = None
    nonce_attested: bool | None = None


def evaluate_canary_row(
    response_body: str,
    *,
    canary_ref: str,
    vault: SecretsVault,
) -> PredicateVerdict:
    """Verify whether a ground-truth canary_row value appeared in the response body.

    Resolves `canary_ref` through `SecretsVault` so the raw canary never appears in verdicts.
    """
    canary_value = vault.resolve_for_sink(canary_ref, sink_url="oracle://canary_row", actor="oracle.canary_row")
    if not canary_value:
        return PredicateVerdict(
            predicate_type="canary_row",
            verified=False,
            detail="Empty canary value in vault",
        )
    hit = canary_value in response_body
    return PredicateVerdict(
        predicate_type="canary_row",
        verified=hit,
        detail="Canary row observed in response" if hit else "Canary row absent from response",
        verification_level="oracle_verified",
    )


def evaluate_oob_canary(
    listener_base_url: str,
    *,
    token: str,
    timeout_s: int = 10,
    allowed_hosts: frozenset[str] = _ALLOWED_CANARY_HOSTS,
) -> PredicateVerdict:
    """Query the allowlisted local canary listener `/_verify/<token>` endpoint."""
    parsed = urlparse(listener_base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid canary listener URL: {listener_base_url!r}")
    host = parsed.hostname.lower()
    if host not in allowed_hosts:
        raise ValueError(f"Canary listener host {host!r} is not in allowlist")
    if not token or "/" in token or ".." in token:
        raise ValueError(f"Invalid canary token: {token!r}")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout_s)
    try:
        conn.request("GET", f"/_verify/{token}")
        resp = conn.getresponse()
        raw_body = resp.read().decode("utf-8", errors="replace")
        payload = json.loads(raw_body)
    except (http.client.HTTPException, json.JSONDecodeError, OSError) as exc:
        return PredicateVerdict(
            predicate_type="oob_canary",
            verified=False,
            detail=f"Canary listener query failed: {exc}",
        )
    finally:
        conn.close()

    hit = bool(payload.get("hit", False))
    count = int(payload.get("count", 0))
    return PredicateVerdict(
        predicate_type="oob_canary",
        verified=hit,
        detail=f"OOB canary recorded {count} hit(s)" if hit else "No OOB canary hit recorded",
        verification_level="oracle_verified",
    )


def evaluate_cross_identity_differential(
    *,
    baseline_status: int,
    baseline_body: str,
    probe_status: int,
    probe_body: str,
    canary_ref: str,
    vault: SecretsVault,
) -> PredicateVerdict:
    """Two-step baseline + cross-identity differential access-control predicate.

    Step 1 (baseline): Owner identity must receive 2xx with the resource canary present.
    Step 2 (probe): Non-owner identity receiving 2xx with the resource canary confirms broken access control.
    """
    canary_value = vault.resolve_for_sink(
        canary_ref,
        sink_url="oracle://cross_identity",
        actor="oracle.cross_identity",
    )
    baseline_ok = 200 <= baseline_status < 300 and canary_value in baseline_body
    if not baseline_ok:
        return PredicateVerdict(
            predicate_type="cross_identity_differential",
            verified=False,
            detail=f"Owner baseline check failed (status={baseline_status})",
            verification_level="oracle_verified",
        )

    probe_leaked = 200 <= probe_status < 300 and canary_value in probe_body
    if probe_leaked:
        return PredicateVerdict(
            predicate_type="cross_identity_differential",
            verified=True,
            detail=f"Cross-identity probe received status={probe_status} with owner canary",
            verification_level="oracle_verified",
        )
    return PredicateVerdict(
        predicate_type="cross_identity_differential",
        verified=False,
        detail=f"Cross-identity probe blocked (status={probe_status})",
        verification_level="oracle_verified",
    )
