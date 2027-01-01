"""Commit 5 (v0.3.0) tests: Pluggable YAML attack-chain playbooks & architectural invariants."""

from __future__ import annotations

from pathlib import Path

from jamie.graph.context_graph import build_security_context_graph
from jamie.proactive.chains import (
    evaluate_chain_playbooks,
    evaluate_invariants,
    load_chain_playbooks,
    load_invariants,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_builtin_and_custom_chain_playbooks_and_invariants(tmp_path: Path) -> None:
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "service.py").write_text(
        "import subprocess\n"
        "@app.post('/api/admin/export')\n"
        "def export(cur, uid):\n"
        "    return cur.execute(f'SELECT * FROM t WHERE id={uid}')\n\n"
        "@app.post('/api/mcp/tool')\n"
        "def mcp_tool(cmd):\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (app_dir / "Dockerfile").write_text("FROM python:latest\nUSER root\n", encoding="utf-8")

    # Add a custom user-authored chain playbook
    custom_dir = tmp_path / "my_chains"
    custom_dir.mkdir()
    (custom_dir / "custom_export.yaml").write_text(
        "id: custom-admin-export\n"
        "title: Custom Admin Export Check\n"
        "severity: critical\n"
        "cwes: ['CWE-862']\n"
        "match:\n"
        "  entrypoint_path_regex: '^/api/admin/export$'\n"
        "  require_missing_auth: true\n"
        "red_team_focus: Check admin export exposure.\n"
        "skeptic_disproof_checklist:\n"
        "  - Verify upstream middleware.\n",
        encoding="utf-8",
    )

    playbooks = load_chain_playbooks(extra_dirs=[custom_dir])
    pb_ids = {pb.id for pb in playbooks}
    assert {
        "chain-authz-idor-cross-layer",
        "chain-ssrf-to-iam-pivot",
        "chain-reachable-cve-exploit",
        "chain-state-machine-skip",
        "chain-ai-confused-deputy",
        "custom-admin-export",
    }.issubset(pb_ids)

    graph = build_security_context_graph(app_dir)
    matches = evaluate_chain_playbooks(graph, playbooks, app_dir)
    matched_ids = {m.playbook_id for m in matches}
    assert "chain-authz-idor-cross-layer" in matched_ids
    assert "chain-state-machine-skip" in matched_ids
    assert "chain-ai-confused-deputy" in matched_ids
    assert "custom-admin-export" in matched_ids

    invs = load_invariants(REPO_ROOT / "configs" / "invariants.example.yaml")
    violations = evaluate_invariants(graph, invs)
    assert any(v.invariant_id == "inv-admin-auth-required" for v in violations)
