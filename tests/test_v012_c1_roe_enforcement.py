"""Regression tests for v0.1.2 Commit 1: fail-closed RoE signing, time window, and repo scope enforcement."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from jamie.cli.main import main as cli_main
from jamie.policy.roe import RoEValidationError, load_roe, sign_roe_hmac
from jamie.runtime.runner import run_mission

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_roe(
    path: Path,
    *,
    repos: list[str],
    end_utc: str | None = None,
    sign_key: str | None = None,
) -> Path:
    now = datetime.now(UTC)
    base = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml").model_dump(mode="json")
    base["scope"]["repos"] = repos
    base["authorization"]["window_utc"] = {
        "start": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end": end_utc or (now + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    base["authorization"]["signature"]["value"] = ""
    if sign_key is not None:
        base["authorization"]["signature"]["value"] = sign_roe_hmac(base, sign_key)
    path.write_text(yaml.safe_dump(base, sort_keys=False), encoding="utf-8")
    return path


def test_live_run_rejects_unsigned_expired_and_out_of_scope_roe(tmp_path: Path) -> None:
    target = tmp_path / "allowed_repo"
    target.mkdir()
    outside = tmp_path / "outside_repo"
    outside.mkdir()
    secret = "roe-test-hmac-key"

    # 1. Unsigned RoE must fail closed on live run
    unsigned_roe = _write_roe(tmp_path / "unsigned.yaml", repos=[str(target)], sign_key=None)
    with pytest.raises(RoEValidationError):
        run_mission(roe_path=unsigned_roe, db_path=tmp_path / "db1.db", target_repo=target, dry_run=False)

    # 2. Expired RoE (ended in 2020) must fail closed even when properly signed
    expired_roe = _write_roe(
        tmp_path / "expired.yaml",
        repos=[str(target)],
        end_utc="2020-12-31T23:59:59Z",
        sign_key=secret,
    )
    with pytest.raises(RoEValidationError):
        run_mission(
            roe_path=expired_roe,
            db_path=tmp_path / "db2.db",
            target_repo=target,
            dry_run=False,
            hmac_key=secret,
        )

    # 3. Signed + active RoE must still reject --target outside scope.repos
    valid_roe = _write_roe(tmp_path / "valid.yaml", repos=[str(target)], sign_key=secret)
    with pytest.raises(RoEValidationError, match="outside authorized roe.scope.repos"):
        run_mission(
            roe_path=valid_roe,
            db_path=tmp_path / "db3.db",
            target_repo=outside,
            dry_run=False,
            hmac_key=secret,
        )

    # 4. Signed + active + in-scope target succeeds
    summary = run_mission(
        roe_path=valid_roe,
        db_path=tmp_path / "db4.db",
        target_repo=target,
        dry_run=False,
        hmac_key=secret,
    )
    assert summary.status == "COMPLETED"


def test_cli_roe_sign_produces_verifiable_roe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "app"
    target.mkdir()
    unsigned = _write_roe(tmp_path / "roe.in.yaml", repos=[str(target)], sign_key=None)
    signed = tmp_path / "roe.signed.yaml"
    monkeypatch.setenv("JAMIE_TEST_SIGN_KEY", "cli-signing-secret")

    rc = cli_main(["roe", "sign", "--roe", str(unsigned), "--out", str(signed), "--hmac-key-env", "JAMIE_TEST_SIGN_KEY"])
    assert rc == 0

    summary = run_mission(
        roe_path=signed,
        db_path=tmp_path / "signed.db",
        target_repo=target,
        dry_run=False,
        hmac_key="cli-signing-secret",
    )
    assert summary.status == "COMPLETED"
