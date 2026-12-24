"""Tests for P2.4 Quality Engineer, Quality Gate Oracle, and full 10-core-agent roster."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.loader import load_agent_specs
from jamie.agents.quality_engineer import QualityEngineerAgent
from jamie.core.blackboard import Blackboard
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_full_ten_core_agent_roster_loads() -> None:
    specs = load_agent_specs(REPO_ROOT / "configs")
    assert set(specs.keys()) == {
        "security_engineer",
        "security_systems_engineer",
        "red_team",
        "pen_tester",
        "blue_team",
        "swe_agent",
        "test_engineer",
        "quality_engineer",
        "reviewer_engineer",
        "manager",
    }
    assert specs["reviewer_engineer"].advisory_only is True
    assert specs["manager"].advisory_only is True


def test_quality_engineer_and_quality_gate_oracle(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "bb.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    qe = QualityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)

    clean_file = tmp_path / "clean.py"
    clean_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    res_ok = qe.run_quality_gates(files=[clean_file], finding_id="f-1")
    assert res_ok.passed is True

    bad_file = tmp_path / "bad.py"
    bad_file.write_text(
        "def risky(x):\n    try:\n        return 1 / x\n    except:\n        return 0\n",
        encoding="utf-8",
    )
    res_bad = qe.run_quality_gates(files=[bad_file], finding_id="f-1")
    assert res_bad.passed is False
    assert any(c.name == "no_bare_except" and not c.passed for c in res_bad.checks)
    bb.close()
