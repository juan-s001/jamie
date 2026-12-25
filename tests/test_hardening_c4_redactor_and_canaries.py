"""Regression tests for Commit 4: comprehensive secret redaction and live-vault canary scrubbing."""

from __future__ import annotations

import base64

from jamie.models.redactor import Redactor, SecretsVault


def test_redactor_catches_all_reported_secret_formats() -> None:
    redactor = Redactor(internal_hosts=["internal.corp.local"])

    # Dynamically construct synthetic test strings so static secret scanners don't flag test fixtures
    pkcs8_key = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n-----END " + "PRIVATE KEY-----"
    aws_secret = "aws_secret_access_key=" + ("wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY")
    gh_fine = "github_pat_" + ("11ABCDEFG0123456789_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ")
    stripe_key = "sk_" + "live_" + "51H8abcdef1234567890ABCDEF"
    slack_tok = "xoxb" + "-1234567890-1234567890-abcdefghijklmnop"
    google_key = "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"
    npm_tok = "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    jwt_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    db_url = "postgresql://" + "admin:Sup3rS3cretPass@db.internal.corp.local:5432/prod"
    basic_hdr = "Authorization: Basic " + base64.b64encode(b"admin:supersecret").decode("ascii")
    generic_pw = "password=" + "MyS3cretPass99"

    samples = [
        ("PEM_BLOCK", pkcs8_key),
        ("AWS_SECRET", aws_secret),
        ("GITHUB_FINE_PAT", gh_fine),
        ("STRIPE_KEY", stripe_key),
        ("SLACK_TOKEN", slack_tok),
        ("GOOGLE_API_KEY", google_key),
        ("NPM_TOKEN", npm_tok),
        ("JWT_TOKEN", jwt_tok),
        ("URL_CREDENTIALS", db_url),
        ("BASIC_AUTH", basic_hdr),
        ("GENERIC_SECRET", generic_pw),
    ]

    for label, raw in samples:
        redacted = redactor.redact_for_cloud(f"log line: {raw} end")
        assert f"[REDACTED:{label}]" in redacted, f"Failed to redact {label}: {redacted!r}"
        assert raw not in redacted


def test_redactor_live_vault_and_from_context_scrubbing() -> None:
    vault = SecretsVault(mission_id="m-live")
    redactor = Redactor.from_context(
        vault=vault,
        scope_urls=["http://127.0.0.1:8080", "https://staging-api.internal.local:8443"],
    )

    # Register a canary AFTER Redactor was constructed — live vault wiring must still scrub it
    vault.register("late_canary", "LIVE_CANARY_TOKEN_555")
    scrubbed = redactor.scrub_canaries("body=LIVE_CANARY_TOKEN_555")
    assert "LIVE_CANARY_TOKEN_555" not in scrubbed
    assert "{{ORACLE_CANARY_HIT}}" in scrubbed

    cloud = redactor.redact_for_cloud("hit staging-api.internal.local with LIVE_CANARY_TOKEN_555")
    assert "staging-api.internal.local" not in cloud
    assert "[REDACTED:INTERNAL_HOST]" in cloud
    assert "LIVE_CANARY_TOKEN_555" not in cloud
