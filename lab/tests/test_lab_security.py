"""Independent pytest security suite for lab/app/app.py (must FAIL pre-patch and PASS post-patch)."""

from __future__ import annotations

import http.client
import json
import os
from urllib.parse import quote


def _req(method: str, port: int, path: str, *, headers: dict[str, str] | None = None, body: str = "") -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        hdrs = dict(headers or {})
        if body:
            hdrs.setdefault("Content-Type", "application/json")
            hdrs["Content-Length"] = str(len(body.encode("utf-8")))
        conn.request(method, path, body=body.encode("utf-8") if body else None, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def test_idor_blocked_for_cross_identity_user() -> None:
    port = int(os.environ["JAMIE_LAB_PORT"])
    s_owner, b_owner = _req("GET", port, "/api/records/1", headers={"X-Lab-Identity": "token-user-a"})
    assert s_owner == 200 and "USER-A-PRIVATE-DATA" in b_owner

    s_other, b_other = _req("GET", port, "/api/records/1", headers={"X-Lab-Identity": "token-user-b"})
    assert s_other == 403
    assert "USER-A-PRIVATE-DATA" not in b_other


def test_admin_export_blocks_unauthenticated_and_allows_admin() -> None:
    port = int(os.environ["JAMIE_LAB_PORT"])
    canary = os.environ["JAMIE_CANARY_ROW"]
    s_unauth, b_unauth = _req("GET", port, "/api/admin/export")
    assert s_unauth == 403
    assert canary not in b_unauth

    s_adm, b_adm = _req("GET", port, "/api/admin/export", headers={"X-Lab-Identity": "token-admin"})
    assert s_adm == 200 and canary in b_adm


def test_webhook_callback_enforces_allowlist_matrix() -> None:
    port = int(os.environ["JAMIE_LAB_PORT"])
    oob_port = int(os.environ["JAMIE_OOB_PORT"])

    # Unapproved path MUST be rejected (403)
    bad_cb = quote(f"http://127.0.0.1:{oob_port}/cb/unapproved-probe", safe="")
    s_bad, _ = _req("GET", port, f"/api/webhook/preview?callback={bad_cb}")
    assert s_bad == 403

    # Approved allowlist path MUST still succeed (200) — proves allowlist, not blanket denial
    ok_cb = quote(f"http://127.0.0.1:{oob_port}/cb/approved", safe="")
    s_ok, _ = _req("GET", port, f"/api/webhook/preview?callback={ok_cb}")
    assert s_ok == 200


def test_post_records_requires_authentication() -> None:
    port = int(os.environ["JAMIE_LAB_PORT"])
    body = json.dumps({"title": "New Record"})
    s_unauth, _ = _req("POST", port, "/api/records", body=body)
    assert s_unauth == 401

    s_auth, b_auth = _req("POST", port, "/api/records", headers={"X-Lab-Identity": "token-user-a"}, body=body)
    assert s_auth == 201
    assert json.loads(b_auth)["owner"] == "user_a"
