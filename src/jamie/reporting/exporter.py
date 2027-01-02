"""Report exporters for Markdown, JSON, and SARIF 2.1.0 from Blackboard events."""

from __future__ import annotations

import json
from typing import Any

from jamie.core.blackboard import Blackboard, ChainTamperError
from jamie.core.schemas import EventType


def _verify_chain_status(blackboard: Blackboard) -> tuple[bool, str | None]:
    try:
        blackboard.verify_chain()
        return True, None
    except ChainTamperError as exc:
        return False, str(exc)


def _collect_findings_summary(blackboard: Blackboard, mission_id: str) -> dict[str, dict[str, Any]]:
    events = blackboard.list_events(mission_id=mission_id)
    findings: dict[str, dict[str, Any]] = {}
    for ev in events:
        fid = ev.finding_id
        if not fid:
            continue
        entry = findings.setdefault(
            fid,
            {
                "finding_id": fid,
                "state": "UNKNOWN",
                "title": fid,
                "file_path": "unknown",
                "line_start": 1,
                "cwe": None,
                "verification_level": None,
                "nonce_attested": None,
                "reviewer_concurs": None,
                "reviewer_comments": [],
                "events": 0,
            },
        )
        entry["events"] += 1
        if ev.event_type == EventType.CANDIDATE_CREATED:
            entry["title"] = ev.payload.get("title", fid)
            entry["file_path"] = ev.payload.get("file_path", "unknown")
            entry["line_start"] = int(ev.payload.get("line_number", ev.payload.get("line_start", 1)))
            entry["cwe"] = ev.payload.get("cwe")
            entry["state"] = "CANDIDATE"
        elif ev.event_type == EventType.FINDING_STATE_CHANGED:
            entry["state"] = ev.payload.get("to") or ev.payload.get("to_state") or entry["state"]
        elif ev.event_type in (EventType.ORACLE_PASSED, EventType.ORACLE_FAILED):
            if ev.payload.get("verification_level"):
                entry["verification_level"] = ev.payload["verification_level"]
            if "nonce_attested" in ev.payload and ev.payload["nonce_attested"] is not None:
                entry["nonce_attested"] = bool(ev.payload["nonce_attested"])
        elif ev.event_type == EventType.REVIEW_NOTE_RECORDED:
            entry["reviewer_concurs"] = ev.payload.get("concurs")
            entry["reviewer_comments"] = list(ev.payload.get("comments") or [])
    return findings


def _collect_hotspots(blackboard: Blackboard, mission_id: str) -> list[dict[str, Any]]:
    hotspots: list[dict[str, Any]] = []
    for ev in blackboard.list_events(mission_id=mission_id):
        if ev.event_type in (EventType.ORACLE_PASSED, EventType.ORACLE_FAILED):
            if ev.payload.get("kind") == "quality_gate" and isinstance(ev.payload.get("hotspots"), list):
                hotspots = list(ev.payload["hotspots"])
    return hotspots


def _collect_iac_findings(blackboard: Blackboard, mission_id: str) -> list[dict[str, Any]]:
    iac_findings: list[dict[str, Any]] = []
    for ev in blackboard.list_events(mission_id=mission_id):
        if ev.event_type in (EventType.ORACLE_PASSED, EventType.ORACLE_FAILED):
            if ev.payload.get("kind") == "iac_scan" and isinstance(ev.payload.get("findings"), list):
                iac_findings = list(ev.payload["findings"])
    return iac_findings


def export_report(blackboard: Blackboard, *, mission_id: str, fmt: str = "markdown") -> str:
    """Export mission findings and audit summary in `markdown`, `json`, or `sarif` (2.1.0)."""
    findings_map = _collect_findings_summary(blackboard, mission_id)
    findings = list(findings_map.values())
    hotspots = _collect_hotspots(blackboard, mission_id)
    iac_findings = _collect_iac_findings(blackboard, mission_id)
    hash_ok, hash_err = _verify_chain_status(blackboard)

    if fmt == "json":
        return json.dumps(
            {
                "mission_id": mission_id,
                "audit_chain_valid": hash_ok,
                "audit_chain_error": hash_err,
                "findings": findings,
                "iac_findings": iac_findings,
                "complexity_hotspots": hotspots,
            },
            indent=2,
        )

    if fmt == "sarif":
        sarif: dict[str, Any] = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Jamie",
                            "version": "0.3.0",
                            "informationUri": "https://github.com/juan-s001/jamie",
                            "rules": [],
                        }
                    },
                    "results": [
                        {
                            "ruleId": str(f.get("cwe") or "JAMIE-FINDING"),
                            "level": "warning" if f["state"] not in ("VERIFIED", "ESCALATED") else "error",
                            "message": {
                                "text": (
                                    f"[{f['state']}] {f['title']}"
                                    + (
                                        f" (verification: {f['verification_level']})"
                                        if f.get("verification_level")
                                        else ""
                                    )
                                    + (
                                        f" (Reviewer: {'CONCURS' if f['reviewer_concurs'] else 'DOES NOT CONCUR'})"
                                        if f.get("reviewer_concurs") is not None
                                        else ""
                                    )
                                )
                            },
                            "properties": {
                                "verification_level": f.get("verification_level"),
                                "nonce_attested": f.get("nonce_attested"),
                                "reviewer_concurs": f.get("reviewer_concurs"),
                                "reviewer_comments": f.get("reviewer_comments", []),
                            },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": str(f["file_path"])},
                                        "region": {"startLine": int(f["line_start"])},
                                    }
                                }
                            ],
                        }
                        for f in findings
                    ],
                }
            ],
        }
        return json.dumps(sarif, indent=2)

    if fmt == "markdown":
        lines = [
            f"# Jamie Mission Report: `{mission_id}`",
            "",
            f"- **Audit Hash Chain**: {'VALID' if hash_ok else f'INVALID ({hash_err})'}",
            f"- **Total Findings**: {len(findings)}",
            f"- **IaC Findings**: {len(iac_findings)}",
            f"- **Complexity Hotspots**: {len(hotspots)}",
            "",
            "| Finding ID | State | Verification | Reviewer | CWE | Location | Title |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for f in findings:
            ver_lvl = f.get("verification_level") or "-"
            rev = "-"
            if f.get("reviewer_concurs") is True:
                rev = "CONCURS"
            elif f.get("reviewer_concurs") is False:
                rev = "DOES NOT CONCUR"
            lines.append(
                f"| `{f['finding_id']}` | `{f['state']}` | `{ver_lvl}` | `{rev}` | `{f.get('cwe') or '-'}` | "
                f"`{f['file_path']}:{f['line_start']}` | {f['title']} |"
            )
        if iac_findings:
            lines.extend(
                [
                    "",
                    "## IaC Findings",
                    "",
                    "| Rule ID | Severity | Location | Message |",
                    "| :--- | :--- | :--- | :--- |",
                ]
            )
            for item in iac_findings:
                lines.append(
                    f"| `{item.get('rule_id', '?')}` | `{item.get('severity', '?')}` | "
                    f"`{item.get('file_path', '?')}:{item.get('line_number', 1)}` | {item.get('message', '')} |"
                )
        if hotspots:
            lines.extend(
                [
                    "",
                    "## Complexity Hotspots (Top 15)",
                    "",
                    "| CC | Function | Location |",
                    "| ---: | :--- | :--- |",
                ]
            )
            for h in hotspots[:15]:
                lines.append(
                    f"| `{h.get('cc', 0)}` | `{h.get('function_name', '?')}` | "
                    f"`{h.get('file_path', '?')}:{h.get('line_number', 1)}` |"
                )
        return "\n".join(lines) + "\n"

    raise ValueError(f"Unsupported report format: {fmt!r} (expected markdown, json, or sarif)")
