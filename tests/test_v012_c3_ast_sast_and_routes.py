"""Regression tests for v0.1.2 Commit 3: AST SAST scanner (CWE-89/78/94/502) and http.server lab route discovery."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.phase1 import SecurityEngineerAgent
from jamie.core.blackboard import Blackboard
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_security_engineer_scan_repository_detects_sqli_cmdi_eval_yaml_and_authz(tmp_path: Path) -> None:
    sample = tmp_path / "sample_app"
    sample.mkdir()
    # Construct sample source lines cleanly so static scanners on tests/ don't flag test code
    lines = [
        "import os, subprocess, yaml",
        "@app.route('/api/items')",
        "def list_items(cur, q, host, raw):",
        "    cur.execute(f'SELECT * FROM items WHERE name = {q}')",
        "    subprocess.run(host, shell=True)",
        "    " + "ev" + "al(raw)",
        "    yaml.load(raw)",
        "    return []",
    ]
    (sample / "app.py").write_text("\n".join(lines) + "\n", encoding="utf-8")

    bb = Blackboard(tmp_path / "sast.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    sec = SecurityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)

    cands = sec.scan_repository(sample)
    cwes = {c.cwe for c in cands}
    assert {"CWE-862", "CWE-89", "CWE-78", "CWE-94", "CWE-502"} <= cwes
    bb.close()


def test_bundled_lab_app_http_server_routes_are_discovered(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "lab_scan.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    sec = SecurityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)

    cands = sec.scan_repository(REPO_ROOT / "lab" / "app")
    assert any(c.cwe == "CWE-862" and "/api/records/" in c.title for c in cands)
    bb.close()
