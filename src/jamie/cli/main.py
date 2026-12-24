"""Stdlib argparse CLI for Jamie (`doctor`, `run`, `status`, `checkpoints`, `audit verify`, `report`)."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard, ChainTamperError
from jamie.core.schemas import CheckpointAction, EventType
from jamie.models.router import load_models_config
from jamie.policy.roe import load_roe
from jamie.reporting.exporter import export_report
from jamie.sandbox.broker import SandboxBroker


def _verify_chain(bb: Blackboard) -> tuple[bool, str | None]:
    try:
        bb.verify_chain()
        return True, None
    except ChainTamperError as exc:
        return False, str(exc)


def _cmd_doctor(args: argparse.Namespace) -> int:
    checks: dict[str, object] = {
        "python_version": sys.version.split()[0],
        "python_ok": sys.version_info >= (3, 12),
        "git_installed": shutil.which("git") is not None,
        "docker_available": SandboxBroker.is_docker_available(),
    }
    if args.models:
        cfg = load_models_config(Path(args.models))
        checks["models_profiles"] = sorted(cfg.profiles.keys())
    print(json.dumps(checks, indent=2))
    return 0 if checks["python_ok"] and checks["git_installed"] else 1


def _cmd_run(args: argparse.Namespace) -> int:
    roe = load_roe(Path(args.roe))
    bb = Blackboard(Path(args.db))
    try:
        bb.append_event(
            mission_id=roe.mission_id,
            actor="cli.run",
            event_type=EventType.MISSION_CREATED,
            payload={
                "mission_id": roe.mission_id,
                "tier": roe.autonomy.tier,
                "dry_run": bool(args.dry_run),
            },
        )
        print(json.dumps({"mission_id": roe.mission_id, "tier": roe.autonomy.tier, "status": "INITIALIZED"}))
        return 0
    finally:
        bb.close()


def _cmd_status(args: argparse.Namespace) -> int:
    bb = Blackboard(Path(args.db))
    try:
        events = bb.list_events(mission_id=args.mission)
        hash_ok, hash_err = _verify_chain(bb)
        print(
            json.dumps(
                {
                    "mission_id": args.mission,
                    "event_count": len(events),
                    "audit_chain_valid": hash_ok,
                    "audit_chain_error": hash_err,
                },
                indent=2,
            )
        )
        return 0
    finally:
        bb.close()


def _cmd_checkpoints_list(args: argparse.Namespace) -> int:
    bb = Blackboard(Path(args.db))
    try:
        mgr = CheckpointManager(bb, mission_id=args.mission)
        cps = mgr.list_checkpoints(pending_only=bool(args.pending))
        print(json.dumps([c.model_dump(mode="json") for c in cps], indent=2))
        return 0
    finally:
        bb.close()


def _cmd_checkpoints_resolve(args: argparse.Namespace) -> int:
    bb = Blackboard(Path(args.db))
    try:
        mgr = CheckpointManager(bb, mission_id=args.mission)
        rec = mgr.resolve_checkpoint(
            checkpoint_id=args.id,
            action=CheckpointAction(args.action),
            actor=args.actor,
            note=args.note,
        )
        print(json.dumps(rec.model_dump(mode="json"), indent=2))
        return 0
    finally:
        bb.close()


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    bb = Blackboard(Path(args.db))
    try:
        ok, err = _verify_chain(bb)
        print(json.dumps({"valid": ok, "error": err}, indent=2))
        return 0 if ok else 2
    finally:
        bb.close()


def _cmd_report(args: argparse.Namespace) -> int:
    bb = Blackboard(Path(args.db))
    try:
        rendered = export_report(bb, mission_id=args.mission, fmt=args.format)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
        return 0
    finally:
        bb.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="jamie", description="Jamie Active Defense & Hardening Swarm CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Check runtime environment and optional models.yaml")
    p_doc.add_argument("--models", type=str, default=None, help="Path to models.yaml")
    p_doc.set_defaults(func=_cmd_doctor)

    p_run = sub.add_parser("run", help="Initialize and run a mission from roe.yaml")
    p_run.add_argument("--roe", required=True, type=str, help="Path to roe.yaml")
    p_run.add_argument("--db", required=True, type=str, help="Path to Blackboard SQLite DB")
    p_run.add_argument("--dry-run", action="store_true", help="Validate and initialize without active execution")
    p_run.set_defaults(func=_cmd_run)

    p_status = sub.add_parser("status", help="Show mission event summary")
    p_status.add_argument("--db", required=True, type=str)
    p_status.add_argument("--mission", required=True, type=str)
    p_status.set_defaults(func=_cmd_status)

    p_cp = sub.add_parser("checkpoints", help="List or resolve human checkpoints")
    cp_sub = p_cp.add_subparsers(dest="cp_cmd", required=True)

    p_cp_list = cp_sub.add_parser("list", help="List checkpoints")
    p_cp_list.add_argument("--db", required=True, type=str)
    p_cp_list.add_argument("--mission", required=True, type=str)
    p_cp_list.add_argument("--pending", action="store_true")
    p_cp_list.set_defaults(func=_cmd_checkpoints_list)

    p_cp_res = cp_sub.add_parser("resolve", help="Resolve a pending checkpoint")
    p_cp_res.add_argument("--db", required=True, type=str)
    p_cp_res.add_argument("--mission", required=True, type=str)
    p_cp_res.add_argument("--id", required=True, type=str)
    p_cp_res.add_argument("--action", required=True, choices=[a.value for a in CheckpointAction])
    p_cp_res.add_argument("--actor", required=True, type=str)
    p_cp_res.add_argument("--note", type=str, default=None)
    p_cp_res.set_defaults(func=_cmd_checkpoints_resolve)

    p_aud = sub.add_parser("audit", help="Audit log integrity tools")
    aud_sub = p_aud.add_subparsers(dest="audit_cmd", required=True)
    p_aud_ver = aud_sub.add_parser("verify", help="Verify Blackboard SHA-256 hash chain")
    p_aud_ver.add_argument("--db", required=True, type=str)
    p_aud_ver.set_defaults(func=_cmd_audit_verify)

    p_rep = sub.add_parser("report", help="Export mission report (markdown, json, sarif)")
    p_rep.add_argument("--db", required=True, type=str)
    p_rep.add_argument("--mission", required=True, type=str)
    p_rep.add_argument("--format", default="markdown", choices=["markdown", "json", "sarif"])
    p_rep.add_argument("--output", type=str, default=None)
    p_rep.set_defaults(func=_cmd_report)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
