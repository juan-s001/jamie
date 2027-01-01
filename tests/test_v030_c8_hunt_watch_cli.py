"""Commit 8 (v0.3.0) tests: `jamie chains`, `jamie hunt`, and incremental `jamie watch` delta tracking."""

from __future__ import annotations

import json
from pathlib import Path

from jamie.cli.main import main as cli_main


def test_cli_chains_hunt_and_incremental_watch(tmp_path: Path, capsys) -> None:
    app = tmp_path / "app"
    app.mkdir()
    (app / "service.py").write_text(
        "@app.post('/api/admin/export')\n"
        "def export(cur, uid):\n"
        "    return cur.execute(f'SELECT * FROM t WHERE id={uid}')\n",
        encoding="utf-8",
    )
    state_db = tmp_path / "watch.sqlite"

    # 1. jamie chains list
    assert cli_main(["chains", "list"]) == 0
    chains_out = json.loads(capsys.readouterr().out)
    assert chains_out["valid"] is True
    assert chains_out["count"] >= 5

    # 2. jamie hunt --json
    assert cli_main(["hunt", str(app), "--json"]) == 0
    hunt_out = json.loads(capsys.readouterr().out)
    assert hunt_out["languages_detected"] == ["python"]
    assert len(hunt_out["chain_matches"]) >= 1

    # 3. jamie watch first cycle reports NEW drift findings
    assert cli_main(["watch", str(app), "--state-db", str(state_db), "--once", "--json"]) == 0
    w1 = json.loads(capsys.readouterr().out)
    assert len(w1["new_fingerprints"]) >= 1

    # 4. Second watch cycle on unchanged repo reports ZERO new drift findings
    assert cli_main(["watch", str(app), "--state-db", str(state_db), "--once", "--json"]) == 0
    w2 = json.loads(capsys.readouterr().out)
    assert w2["new_fingerprints"] == []
