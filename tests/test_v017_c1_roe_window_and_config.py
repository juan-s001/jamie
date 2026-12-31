"""Regression tests for v0.1.7 Commit 1: lab RoE active window and zero wildcard ignores in purpleguard.toml."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from jamie.policy.roe import load_roe


def test_bundled_lab_roe_window_is_currently_active() -> None:
    roe_path = Path(__file__).resolve().parents[1] / "configs" / "roe.lab.yaml"
    roe = load_roe(roe_path)
    assert roe.authorization.window_utc.is_active(datetime.now(UTC)) is True


def test_purpleguard_toml_has_no_blanket_wildcard_ignores() -> None:
    pg_path = Path(__file__).resolve().parents[1] / "purpleguard.toml"
    text = pg_path.read_text(encoding="utf-8")
    assert '["*"]' not in text
