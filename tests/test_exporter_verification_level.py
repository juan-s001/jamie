"""Tests confirming verification_level and nonce_attested surface in JSON, SARIF, and Markdown reports."""

from __future__ import annotations

import json
from pathlib import Path

from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType
from jamie.reporting.exporter import export_report


def test_exporter_surfaces_verification_level_and_nonce_attested(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "bb.db")
    mid = "m-ver-level"
    bb.append_event(mission_id=mid, event_type=EventType.MISSION_CREATED, actor="orchestrator", payload={})

    # Finding 1: command_attested
    bb.append_event(
        mission_id=mid,
        event_type=EventType.CANDIDATE_CREATED,
        actor="agent.security_engineer",
        finding_id="f-cmd",
        payload={"title": "Path traversal", "file_path": "app.py", "line_number": 10, "cwe": "CWE-22"},
    )
    bb.append_event(
        mission_id=mid,
        event_type=EventType.ORACLE_PASSED,
        actor="oracle.verification",
        finding_id="f-cmd",
        payload={
            "verified": True,
            "predicate_type": "command_verifier",
            "verification_level": "command_attested",
            "nonce_attested": True,
        },
    )
    bb.append_event(
        mission_id=mid,
        event_type=EventType.FINDING_STATE_CHANGED,
        actor="orchestrator",
        finding_id="f-cmd",
        payload={"from": "CANDIDATE", "to": "VERIFIED"},
    )

    # Finding 2: oracle_verified
    bb.append_event(
        mission_id=mid,
        event_type=EventType.CANDIDATE_CREATED,
        actor="agent.security_engineer",
        finding_id="f-ora",
        payload={"title": "IDOR", "file_path": "api.py", "line_number": 20, "cwe": "CWE-639"},
    )
    bb.append_event(
        mission_id=mid,
        event_type=EventType.ORACLE_PASSED,
        actor="oracle.verification",
        finding_id="f-ora",
        payload={
            "verified": True,
            "predicate_type": "cross_identity_differential",
            "verification_level": "oracle_verified",
        },
    )

    j = json.loads(export_report(bb, mission_id=mid, fmt="json"))
    by_id = {f["finding_id"]: f for f in j["findings"]}
    assert by_id["f-cmd"]["verification_level"] == "command_attested"
    assert by_id["f-cmd"]["nonce_attested"] is True
    assert by_id["f-ora"]["verification_level"] == "oracle_verified"
    assert by_id["f-ora"]["nonce_attested"] is None

    sarif = json.loads(export_report(bb, mission_id=mid, fmt="sarif"))
    results = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r for r in sarif["runs"][0]["results"]}
    assert results["app.py"]["properties"]["verification_level"] == "command_attested"
    assert results["app.py"]["properties"]["nonce_attested"] is True
    assert "(verification: command_attested)" in results["app.py"]["message"]["text"]
    assert results["api.py"]["properties"]["verification_level"] == "oracle_verified"
    assert "(verification: oracle_verified)" in results["api.py"]["message"]["text"]

    md = export_report(bb, mission_id=mid, fmt="markdown")
    assert "| Finding ID | State | Verification |" in md
    assert "`command_attested`" in md
    assert "`oracle_verified`" in md
