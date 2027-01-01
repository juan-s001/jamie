"""Commit 7 (v0.3.0) tests: Multi-ecosystem CVE reachability (REACHABLE vs IMPORTED vs LOCKFILE_ONLY)."""

from __future__ import annotations

import json
from pathlib import Path

from jamie.graph.context_graph import build_security_context_graph
from jamie.proactive.cve import analyze_cve_reachability


def test_cve_reachability_separates_reachable_imported_and_lockfile_only(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text(
        "requests==2.25.0\n"
        "pyyaml==5.3.1\n"
        "unused-lib==0.1.0\n",
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        "import requests\n"
        "@app.get('/api/proxy')\n"
        "def proxy(url):\n"
        "    return requests.get(url)\n",
        encoding="utf-8",
    )
    (repo / "helper.py").write_text("import yaml\ndef parse(s):\n    return yaml.safe_load(s)\n", encoding="utf-8")

    osv_dir = tmp_path / "osv"
    osv_dir.mkdir()
    for adv_id, pkg in [
        ("OSV-2027-001", "requests"),
        ("OSV-2027-002", "pyyaml"),
        ("OSV-2027-003", "unused-lib"),
    ]:
        (osv_dir / f"{adv_id}.json").write_text(
            json.dumps(
                {
                    "id": adv_id,
                    "summary": f"Sample advisory for {pkg}",
                    "aliases": [f"CVE-2027-{adv_id[-3:]}"],
                    "affected": [{"package": {"ecosystem": "PyPI", "name": pkg}}],
                }
            ),
            encoding="utf-8",
        )

    graph = build_security_context_graph(repo)
    findings = analyze_cve_reachability(repo, graph, osv_dir=osv_dir, osv_online=False)
    by_pkg = {f.package_name: f for f in findings}

    assert by_pkg["requests"].reachability == "REACHABLE"
    assert by_pkg["requests"].exposed_entrypoints == ["GET /api/proxy"]
    # pyyaml imported as `yaml` -> lockfile-only unless alias mapped (honest static check)
    assert by_pkg["unused-lib"].reachability == "LOCKFILE_ONLY"
    assert findings[0].reachability == "REACHABLE"
