"""Verify all 3 seeded vulnerabilities in lab/app/app.py trigger Jamie's real non-LLM verification predicates."""

from __future__ import annotations

import http.client
import importlib.util
import threading
from pathlib import Path
from typing import Any
from urllib.parse import quote

from jamie.core.blackboard import Blackboard
from jamie.models.redactor import SecretsVault
from jamie.oracles.predicates import (
    evaluate_canary_row,
    evaluate_cross_identity_differential,
    evaluate_oob_canary,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_module(rel_path: str, name: str) -> Any:
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _http_get(port: int, path: str, headers: dict[str, str] | None = None) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()


def test_lab_app_triggers_all_three_oracle_predicates(tmp_path: Path) -> None:
    lab_mod = _load_module("lab/app/app.py", "jamie_lab_app_v017")
    canary_mod = _load_module("lab/canary/server.py", "jamie_lab_canary_v017")

    canary_row_val = "CANARY-ROW-TEST-999"
    srv = lab_mod.make_lab_server("127.0.0.1", 0, canary_row_value=canary_row_val)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    oob_srv, _oob_store = canary_mod.make_canary_server("127.0.0.1", 0)
    oob_port = oob_srv.server_address[1]
    oob_thread = threading.Thread(target=oob_srv.serve_forever, daemon=True)
    oob_thread.start()

    bb = Blackboard(tmp_path / "bb.sqlite")
    try:
        vault = SecretsVault(mission_id="m-lab-3vulns", blackboard=bb)
        rec_ref = vault.register("record_1_canary", "USER-A-PRIVATE-DATA")
        row_ref = vault.register("admin_canary_row", canary_row_val)
        oob_token = "oob-tok-v017-123"
        oob_ref = vault.register("oob_tok", oob_token)

        # 1. Cross-Identity Differential (IDOR on /api/records/1)
        s_a, b_a = _http_get(port, "/api/records/1", {"X-Lab-Identity": "token-user-a"})
        s_b, b_b = _http_get(port, "/api/records/1", {"X-Lab-Identity": "token-user-b"})
        v_idor = evaluate_cross_identity_differential(
            baseline_status=s_a,
            baseline_body=b_a,
            probe_status=s_b,
            probe_body=b_b,
            canary_ref=rec_ref,
            vault=vault,
        )
        assert v_idor.verified is True

        # 2. Canary Row Exposure (Missing auth on /api/admin/export)
        s_adm, b_adm = _http_get(port, "/api/admin/export")
        assert s_adm == 200
        v_canary = evaluate_canary_row(b_adm, canary_ref=row_ref, vault=vault)
        assert v_canary.verified is True

        # 3. OOB Canary Callback (Unvalidated loopback callback on /api/webhook/preview)
        cb_url = f"http://127.0.0.1:{oob_port}/cb/{oob_token}"
        s_cb, _ = _http_get(port, f"/api/webhook/preview?callback={quote(cb_url, safe='')}")
        assert s_cb == 200
        v_oob = evaluate_oob_canary(
            f"http://127.0.0.1:{oob_port}",
            token=oob_token,
        )
        assert v_oob.verified is True
    finally:
        bb.close()
        oob_srv.shutdown()
        oob_srv.server_close()
        srv.shutdown()
        srv.server_close()
