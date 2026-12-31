"""Regression tests for v0.1.5 Commit 3: CWE-22 basename sanitization and broad missing-auth route coverage."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.ast_sast import scan_python_ast_sast
from jamie.agents.phase1 import SecurityEngineerAgent
from jamie.core.blackboard import Blackboard
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe


def test_cwe22_does_not_flag_basename_or_secure_filename_sanitized_paths(tmp_path: Path) -> None:
    app = tmp_path / "files.py"
    app.write_text(
        "\n".join(
            [
                "import os",
                "from pathlib import Path",
                "BASE = '/srv/uploads'",
                "",
                "def safe_basename_inline(name):",
                "    return open(os.path.join(BASE, os.path.basename(name))).read()",
                "",
                "def safe_basename_var(name):",
                "    clean = os.path.basename(name)",
                "    return open(os.path.join(BASE, clean)).read()",
                "",
                "def safe_path_name(name):",
                "    return (Path(BASE) / Path(name).name).read_text()",
                "",
                "def safe_secure_filename(name):",
                "    return open(os.path.join(BASE, secure_filename(name))).read()",
                "",
                "def still_unsafe(name):",
                "    return open(os.path.join(BASE, name)).read()",
            ]
        ),
        encoding="utf-8",
    )

    findings = [f for f in scan_python_ast_sast(tmp_path) if f.cwe == "CWE-22"]
    assert len(findings) == 1
    assert findings[0].line_number == 19


def test_missing_auth_scanner_catches_non_api_routes_and_skips_public_and_authed(tmp_path: Path) -> None:
    app = tmp_path / "web.py"
    app.write_text(
        "\n".join(
            [
                "@app.route('/health')",
                "def health():",
                "    return 'ok'",
                "",
                "@app.route('/login', methods=['POST'])",
                "def login():",
                "    return 'token'",
                "",
                "@app.route('/admin/users')",
                "def admin_users():",
                "    return []",
                "",
                "@app.get('/download/<name>')",
                "def download(name):",
                "    return name",
                "",
                "@app.post('/orders')",
                "def create_order():",
                "    return {}",
                "",
                "@app.route('/profile')",
                "@login_required",
                "def profile():",
                "    return {}",
            ]
        ),
        encoding="utf-8",
    )

    roe = load_roe(Path(__file__).resolve().parents[1] / "configs" / "roe.lab.yaml")
    bb = Blackboard(tmp_path / "bb.sqlite")
    try:
        policy = PolicyEngine(roe, blackboard=bb)
        sec = SecurityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
        cands = sec.scan_unauthenticated_routes(tmp_path)
        flagged = {c.sink_symbol for c in cands}
        assert flagged == {"admin_users", "download", "create_order"}
    finally:
        bb.close()
