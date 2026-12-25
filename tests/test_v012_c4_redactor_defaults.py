"""Regression tests for v0.1.2 Commit 4: Azure, SendGrid, api_token, and default private IP/internal host redaction."""

from __future__ import annotations

from jamie.models.redactor import Redactor


def test_default_redactor_catches_azure_sendgrid_api_token_and_internal_network_info() -> None:
    redactor = Redactor()  # No arguments — defaults must still protect internal IPs/hosts and all secret types

    azure_str = (
        "DefaultEndpointsProtocol=https;AccountName=prodstore;"
        "AccountKey=" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0=="
        ";EndpointSuffix=core.windows.net"
    )
    sendgrid_key = "SG." + "abcdefghijklmnop12" + "." + "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
    api_tok = "api_token: " + "tok_live_9876543210abcdef"

    samples = [
        ("AZURE_CONN_STR", azure_str),
        ("SENDGRID_KEY", sendgrid_key),
        ("GENERIC_SECRET", api_tok),
        ("PRIVATE_IP", "10.24.5.19"),
        ("PRIVATE_IP", "172.16.8.4"),
        ("PRIVATE_IP", "192.168.10.42"),
        ("INTERNAL_HOST", "payments-db.prod.internal"),
        ("INTERNAL_HOST", "vault.corp.local"),
    ]

    for label, raw in samples:
        out = redactor.redact_for_cloud(f"ctx {raw} tail")
        assert f"[REDACTED:{label}]" in out, f"Failed to redact {label}: {out!r}"
        assert raw not in out
