"""Regression tests for v0.1.3 Commit 2: default-on oracle MAC and clean CLI error output."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from jamie.agents.blue_team import BlueTeamAgent
from jamie.agents.quality_engineer import QualityEngineerAgent
from jamie.cli.main import main as cli_main
from jamie.core.blackboard import Blackboard, UnauthorizedEventWriterError
from jamie.core.schemas import EventType
from jamie.oracles.detection import DetectionRule, TelemetryEvent
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_cli_surfaces_clean_json_error_instead_of_traceback(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli_main(
        [
            "run",
            "--roe",
            str(REPO_ROOT / "configs" / "roe.lab.yaml"),
            "--target",
            str(tmp_path),
            "--db",
            str(tmp_path / "err.db"),
        ]
    )
    assert rc == 1
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    err_obj = json.loads(captured.err)
    assert err_obj["type"] == "RoEValidationError"
    assert "signature" in err_obj["error"].lower()


def test_blue_team_and_quality_engineer_sign_oracle_events_with_oracle_secret(tmp_path: Path) -> None:
    secret = b"live-mission-secret"
    bb = Blackboard(tmp_path / "mac_live.db", oracle_secret=secret)
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)

    py_file = tmp_path / "ok.py"
    py_file.write_text("def f() -> int:\n    return 1\n", encoding="utf-8")

    qe = QualityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy, oracle_secret=secret)
    assert qe.run_quality_gates(files=[py_file]).passed is True

    blue = BlueTeamAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy, oracle_secret=secret)
    rule = DetectionRule(rule_id="DET-1", title="Test", match_fields={"k": "v"})
    corpus = [
        TelemetryEvent(event_id="1", source="app", fields={"k": "v"}, expected_alert=True),
        TelemetryEvent(event_id="2", source="app", fields={"k": "x"}, expected_alert=False),
    ]
    assert blue.validate_detection_rule(rule=rule, corpus=corpus).passed is True

    # Forged canonical oracle event without secret is rejected
    with pytest.raises(UnauthorizedEventWriterError):
        bb.append_event(
            mission_id=roe.mission_id,
            actor="oracle.detection",
            event_type=EventType.ORACLE_PASSED,
            payload={"verified": True},
        )
    bb.close()
