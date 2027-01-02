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
    from jamie.policy.roe import validate_roe_window

    checks: dict[str, object] = {
        "python_version": sys.version.split()[0],
        "python_ok": sys.version_info >= (3, 12),
        "git_installed": shutil.which("git") is not None,
        "docker_available": SandboxBroker.is_docker_available(),
    }
    probes_ok = True
    if args.models:
        from jamie.models.router import ModelRouter

        cfg = load_models_config(Path(args.models))
        checks["models_profiles"] = sorted(cfg.profiles.keys())
        if getattr(args, "probe", False):
            router = ModelRouter(cfg, mission_id="jamie-doctor")
            probe_results: dict[str, dict[str, object]] = {}
            for pname in sorted(cfg.profiles.keys()):
                ok, detail = router.probe_profile(pname)
                probe_results[pname] = {"ok": ok, "detail": detail}
                if not ok:
                    probes_ok = False
            checks["models_probe"] = probe_results
            checks["models_probe_ok"] = probes_ok
    if getattr(args, "roe", None):
        roe = load_roe(Path(args.roe))
        warn = validate_roe_window(roe, warn_days=90)
        checks["roe_window_ok"] = True
        checks["roe_window_warning"] = warn
        if warn:
            print(warn, file=sys.stderr)
    print(json.dumps(checks, indent=2))
    return 0 if checks["python_ok"] and checks["git_installed"] and probes_ok else 1


def _cmd_demo(args: argparse.Namespace) -> int:
    from jamie.runtime.runner import run_demo

    result = run_demo(
        output_dir=Path(args.output_dir),
        target_repo=Path(args.target) if getattr(args, "target", None) else None,
    )
    if getattr(args, "json_output", False):
        print(json.dumps(result, indent=2))
    else:
        print(f"Jamie Demo Complete ({result['mission_id']})")
        print(f"  Target:              {result['target_repo']}")
        print(f"  Mission Status:      {result['status']}")
        print(f"  Candidates Found:    {result['candidates_found']}")
        print(f"  IaC Findings:        {result['iac_findings']}")
        print(f"  Blue Team Rules OK:  {result['detection_rules_passed']}")
        pending = result["pending_checkpoints"]
        pending_count = len(pending) if isinstance(pending, list) else 0
        print(f"  Pending CP-4 Gates:  {pending_count}")
        print(f"  Audit Chain & MACs:  VALID ({result['audit_chain_events']} events)")
        print(f"  Markdown Report:     {result['report_md']}")
        print(f"  SARIF 2.1.0 Report:  {result['report_sarif']}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    from typing import Any

    from jamie.runtime.runner import run_scan

    res: dict[str, Any] = run_scan(
        Path(args.target),
        sast_backend=args.sast_backend,
        fail_on=args.fail_on,
    )
    fmt = args.format
    if fmt == "sarif":
        rendered = str(res["sarif"])
    elif fmt == "json":
        payload = {k: v for k, v in res.items() if k != "sarif"}
        rendered = json.dumps(payload, indent=2)
    else:
        lines = [
            f"Jamie Scan ({res['target']})",
            f"  Backend:        {res['sast_backend']}",
            f"  Total Findings: {res['total_findings']} (by severity: {res['by_severity']})",
            f"  Gate (fail-on={res['fail_on']}): {'PASS' if res['gate_passed'] else 'FAIL'}",
        ]
        for f in res["findings"]:
            lines.append(f"  - [{f['severity'].upper()}] {f['cwe']} {f['file_path']}:{f['line_start']} — {f['title']}")
        for iac in res["iac_findings"]:
            lines.append(f"  - [{iac['severity'].upper()}] {iac['rule_id']} {iac['file_path']} — {iac['message']}")
        rendered = "\n".join(lines) + "\n"

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return int(res["exit_code"])


def _cmd_run(args: argparse.Namespace) -> int:
    import importlib.util
    import os

    from jamie.runtime.runner import run_mission

    if getattr(args, "lab", False):
        repo_root = Path(__file__).resolve().parents[3]
        proof_script = repo_root / "benchmarks" / "run_lab_closed_loop.py"
        if not proof_script.is_file():
            raise FileNotFoundError(
                f"--lab requires the Jamie repository lab fixtures (missing {proof_script})"
            )
        spec = importlib.util.spec_from_file_location("jamie_lab_proof_cli", proof_script)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        summary = mod.run_lab_proof(runs=max(1, int(getattr(args, "runs", 1))))
        if getattr(args, "json_output", False):
            print(json.dumps(summary, indent=2))
        else:
            last = summary["per_run"][-1]
            print(f"Jamie Closed-Loop Lab Mission Complete (runs={summary['runs']})")
            print(
                f"  VERIFIED {last['verified']}/3 -> PATCHED {last['patched']}/3 "
                f"-> REPLAY_BLOCKED {last['replay_blocked']}/3 -> CLOSED {last['closed']}/3"
            )
            print(
                f"  Independent pytest:  FAILED pre-patch={last['pre_patch_test_failed']} "
                f"-> PASSED post-patch={last['post_patch_test_passed']}"
            )
            print(f"  Predicates:          {', '.join(summary['predicates_exercised'])}")
            print(f"  Audit Chain & MACs:  VALID ({last['audit_events_verified']} events)")
            print(f"  Median Wall-Clock:   {summary['median_wall_clock_ms']} ms")
        return 0 if summary["all_runs_passed"] else 1

    if not args.roe or not args.db:
        raise ValueError("--roe and --db are required unless --lab is specified")

    hmac_key = os.environ.get(args.hmac_key_env) if args.hmac_key_env else None
    summary = run_mission(
        roe_path=Path(args.roe),
        db_path=Path(args.db),
        target_repo=Path(args.target) if args.target else None,
        models_path=Path(args.models) if args.models else None,
        telemetry_corpus_path=Path(args.telemetry_corpus) if getattr(args, "telemetry_corpus", None) else None,
        llm_profile=args.profile,
        dry_run=bool(args.dry_run),
        hmac_key=hmac_key,
    )
    print(json.dumps(summary.model_dump(mode="json"), indent=2))
    return 0


def _cmd_resume(args: argparse.Namespace) -> int:
    import os
    import shlex

    from jamie.runtime.runner import resume_mission

    hmac_key = (
        os.environ.get(args.hmac_key_env)
        if args.hmac_key_env
        else os.environ.get("JAMIE_HMAC_KEY")
    )
    def _split_cmd(raw: str | None) -> list[str] | None:
        if not raw:
            return None
        parts = shlex.split(raw, posix=(os.name != "nt"))
        if os.name == "nt":
            parts = [
                p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in ("'", '"') else p
                for p in parts
            ]
        return parts

    verify_cmd = _split_cmd(getattr(args, "verify_cmd", None))
    test_cmd = _split_cmd(getattr(args, "test_cmd", None))
    summary = resume_mission(
        roe_path=Path(args.roe),
        db_path=Path(args.db),
        target_repo=Path(args.target) if args.target else None,
        models_path=Path(args.models) if getattr(args, "models", None) else None,
        llm_profile=getattr(args, "profile", "code_precision"),
        hmac_key=hmac_key,
        dry_run=bool(args.dry_run),
        verify_cmd=verify_cmd,
        test_cmd=test_cmd,
    )
    print(json.dumps(summary.model_dump(mode="json"), indent=2))
    return 0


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
    import os
    import secrets

    from jamie.checkpoints.approvals import (
        MultiChannelApprovalRouter,
        SignedApprovalToken,
        sign_approval_token,
    )
    from jamie.checkpoints.manager import CheckpointError, validate_human_actor

    hmac_key = (
        os.environ.get(args.hmac_key_env)
        if getattr(args, "hmac_key_env", None)
        else os.environ.get("JAMIE_HMAC_KEY")
    )
    bb = Blackboard(Path(args.db))
    try:
        mgr = CheckpointManager(bb, mission_id=args.mission)
        if hmac_key:
            validate_human_actor(args.actor)
            channel, _, ident = args.actor.partition(":")
            nonce = getattr(args, "nonce", None) or secrets.token_hex(12)
            sig = getattr(args, "signature", None)
            token = SignedApprovalToken(
                channel=channel,
                checkpoint_id=args.id,
                action=CheckpointAction(args.action),
                actor=ident,
                nonce=nonce,
                note=args.note,
                signature_hex=sig or "",
            )
            if not sig:
                token = sign_approval_token(token, hmac_key)
            elif not getattr(args, "nonce", None):
                raise CheckpointError("--signature requires --nonce")
            router = MultiChannelApprovalRouter(mgr, channel_secrets={channel: hmac_key})
            rec = router.process_approval(token)
        else:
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
    import os

    hmac_key = (
        os.environ.get(args.hmac_key_env)
        if getattr(args, "hmac_key_env", None)
        else os.environ.get("JAMIE_HMAC_KEY")
    )
    bb = Blackboard(Path(args.db))
    try:
        try:
            bb.verify_chain(hmac_key=hmac_key)
            ok, err = True, None
        except ChainTamperError as exc:
            ok, err = False, str(exc)
        print(json.dumps({"valid": ok, "error": err, "oracle_mac_verified": bool(hmac_key)}, indent=2))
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


def _cmd_roe_sign(args: argparse.Namespace) -> int:
    import os
    from datetime import UTC, datetime, timedelta

    import yaml

    from jamie.policy.roe import sign_roe_hmac

    secret = os.environ.get(args.hmac_key_env, "")
    if not secret:
        raise ValueError(f"Environment variable {args.hmac_key_env!r} is empty or unset")
    roe = load_roe(Path(args.roe))
    raw = roe.model_dump(mode="json")
    window_days = getattr(args, "window_days", None)
    if window_days is not None:
        if window_days < 1:
            raise ValueError("--window-days must be >= 1")
        now = datetime.now(UTC)
        raw["authorization"]["window_utc"] = {
            "start": (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "end": (now + timedelta(days=window_days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    raw["authorization"]["signature"]["scheme"] = "hmac-sha256"
    raw["authorization"]["signature"]["value"] = sign_roe_hmac(raw, secret)
    out_path = Path(args.out)
    out_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    print(
        json.dumps(
            {
                "signed_roe": str(out_path),
                "mission_id": roe.mission_id,
                "window_utc": raw["authorization"]["window_utc"],
            },
            indent=2,
        )
    )
    return 0


def _cmd_mcp(_args: argparse.Namespace) -> int:
    from jamie.mcp.server import run_stdio_server

    return run_stdio_server()


def _cmd_chains(args: argparse.Namespace) -> int:
    from jamie.proactive.chains import load_chain_playbooks

    extra = [Path(d) for d in (args.chains_dir or [])]
    playbooks = load_chain_playbooks(extra_dirs=extra or None)
    payload = [
        {"id": pb.id, "title": pb.title, "severity": pb.severity, "cwes": pb.cwes}
        for pb in playbooks
    ]
    print(json.dumps({"valid": True, "count": len(playbooks), "playbooks": payload}, indent=2))
    return 0


def _cmd_hunt(args: argparse.Namespace) -> int:
    from jamie.proactive.hunt import run_proactive_hunt

    extra = [Path(d) for d in (args.chains_dir or [])]
    report = run_proactive_hunt(
        Path(args.target),
        extra_chains_dirs=extra or None,
        invariants_path=Path(args.invariants) if args.invariants else None,
        osv_dir=Path(args.osv_dir) if args.osv_dir else None,
        osv_online=bool(args.osv_online),
        models_path=Path(args.models) if args.models else None,
        red_profile=args.red_profile,
        skeptic_profile=args.skeptic_profile,
        max_budget_usd=float(args.max_budget_usd),
    )
    if args.json_output:
        print(json.dumps(report.model_dump(mode="json"), indent=2))
    else:
        print(f"Jamie Proactive Hunt ({report.target})")
        print(f"  Languages:           {', '.join(report.languages_detected) or 'none'}")
        print(f"  Graph Summary:       {report.graph_summary}")
        print(f"  Chain Playbooks:     {report.playbooks_loaded} loaded, {len(report.chain_matches)} matched")
        print(f"  Invariant Violations:{len(report.invariant_violations)}")
        cve_line = (
            "not checked (no --osv-dir or --osv-online)"
            if report.cve_source == "none"
            else f"{len(report.cve_findings)} (source: {report.cve_source})"
        )
        print(f"  CVE Findings:        {cve_line}")
        print(f"  Arena Verdicts:      {len(report.arena_verdicts)} (cost: ${report.total_llm_cost_usd:.4f})")
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    from jamie.proactive.hunt import run_watch_cycle

    extra = [Path(d) for d in (args.chains_dir or [])]
    report = run_watch_cycle(
        Path(args.target),
        state_db=Path(args.state_db),
        extra_chains_dirs=extra or None,
        invariants_path=Path(args.invariants) if args.invariants else None,
        osv_dir=Path(args.osv_dir) if args.osv_dir else None,
        osv_online=bool(args.osv_online),
        models_path=Path(args.models) if args.models else None,
        red_profile=args.red_profile,
        skeptic_profile=args.skeptic_profile,
        max_budget_usd=float(args.max_budget_usd),
    )
    if args.json_output:
        print(json.dumps(report.model_dump(mode="json"), indent=2))
    else:
        cve_line = (
            "not checked (no --osv-dir or --osv-online)"
            if report.cve_source == "none"
            else f"{len(report.cve_findings)} (source: {report.cve_source})"
        )
        print(f"Jamie Watch Cycle ({report.target})")
        print(f"  New Findings Drift:  {len(report.new_fingerprints)}")
        print(f"  Chain Matches:       {len(report.chain_matches)}")
        print(f"  CVE Findings:        {cve_line}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="jamie", description="Jamie Active Defense & Hardening Swarm CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Check runtime environment, optional models.yaml, and optional roe.yaml window")
    p_doc.add_argument("--models", type=str, default=None, help="Path to models.yaml")
    p_doc.add_argument("--probe", action="store_true", help="Run ModelRouter.probe_profile() on each profile in --models")
    p_doc.add_argument("--roe", type=str, default=None, help="Optional path to roe.yaml to check active window (<90d warns)")
    p_doc.set_defaults(func=_cmd_doctor)

    p_demo = sub.add_parser("demo", help="Run a zero-config deterministic demo (no API keys, no Docker) and write report.md + report.sarif")
    p_demo.add_argument("--output-dir", type=str, default="./jamie-demo-out", help="Directory for demo DB and reports")
    p_demo.add_argument("--target", type=str, default=None, help="Optional target directory override (defaults to bundled lab/app)")
    p_demo.add_argument("--json", dest="json_output", action="store_true", help="Print structured JSON output")
    p_demo.set_defaults(func=_cmd_demo)

    p_scan = sub.add_parser("scan", help="Zero-config DevSecOps scan (SAST + IaC) with SARIF export and --fail-on gate")
    p_scan.add_argument("target", nargs="?", default=".", help="Target directory or file to scan (default: .)")
    p_scan.add_argument("--format", default="text", choices=["text", "json", "sarif"], help="Output format")
    p_scan.add_argument(
        "--fail-on",
        default="high",
        choices=["critical", "high", "medium", "low", "none"],
        help="Fail with exit code 2 if any finding meets or exceeds this severity",
    )
    p_scan.add_argument(
        "--sast-backend",
        default="builtin",
        choices=["builtin", "purpleguard"],
        help="SAST backend (builtin stdlib AST or optional PurpleGuard adapter with fallback)",
    )
    p_scan.add_argument("--output", type=str, default=None, help="Optional file path to write output")
    p_scan.set_defaults(func=_cmd_scan)

    p_run = sub.add_parser("run", help="Run a mission against a target repo from roe.yaml, or --lab for the closed-loop lab proof")
    p_run.add_argument("--roe", required=False, default=None, type=str, help="Path to roe.yaml (required unless --lab)")
    p_run.add_argument("--db", required=False, default=None, type=str, help="Path to Blackboard SQLite DB (required unless --lab)")
    p_run.add_argument("--lab", action="store_true", help="Run the full closed-loop lab mission (3 predicates, real git diff, independent pytest, replay, CP-4)")
    p_run.add_argument("--runs", type=int, default=1, help="Number of consecutive runs in --lab mode (default: 1)")
    p_run.add_argument("--json", dest="json_output", action="store_true", help="Print JSON output in --lab mode")
    p_run.add_argument("--target", type=str, default=None, help="Target repository path (defaults to roe.scope.repos[0])")
    p_run.add_argument("--models", type=str, default=None, help="Optional models.yaml for LLM-assisted triage/specs")
    p_run.add_argument("--telemetry-corpus", type=str, default=None, help="Optional external telemetry_corpus.yaml override")
    p_run.add_argument("--profile", type=str, default="fast_structured", help="Model profile name in models.yaml")
    p_run.add_argument("--hmac-key-env", type=str, default=None, help="Env var holding HMAC key for roe.yaml verification")
    p_run.add_argument("--dry-run", action="store_true", help="Run deterministic checks without LLM calls or checkpoints")
    p_run.set_defaults(func=_cmd_run)

    p_resume = sub.add_parser("resume", help="Resume a paused mission after CP-4 approvals (fail-closed: requires real verifier & git diff)")
    p_resume.add_argument("--roe", required=True, type=str, help="Path to roe.yaml")
    p_resume.add_argument("--db", required=True, type=str, help="Path to Blackboard SQLite DB")
    p_resume.add_argument("--target", type=str, default=None, help="Target repository path (defaults to roe.scope.repos[0])")
    p_resume.add_argument("--models", type=str, default=None, help="Optional models.yaml enabling path-guarded LLM SweAgent worktree patching")
    p_resume.add_argument("--profile", type=str, default="code_precision", help="Model profile in models.yaml for SWE patching (default: code_precision)")
    p_resume.add_argument("--hmac-key-env", type=str, default=None, help="Env var holding HMAC key for RoE & oracle MAC derivation")
    p_resume.add_argument(
        "--verify-cmd",
        type=str,
        default=None,
        help="Per-finding verifier command (must exit 0 AND emit JAMIE_VERIFIED:<JAMIE_FINDING_ID>:<JAMIE_VERIFY_NONCE>)",
    )
    p_resume.add_argument("--test-cmd", type=str, default=None, help="Optional test command executed during replay verification")
    p_resume.add_argument("--dry-run", action="store_true", help="Resume a dry-run mission without RoE signature check")
    p_resume.set_defaults(func=_cmd_resume)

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
    p_cp_res.add_argument("--hmac-key-env", type=str, default=None, help="Env var holding HMAC key for signed approval")
    p_cp_res.add_argument("--nonce", type=str, default=None, help="Unique nonce for signed approval replay protection")
    p_cp_res.add_argument("--signature", type=str, default=None, help="Optional pre-computed HMAC-SHA256 approval signature")
    p_cp_res.set_defaults(func=_cmd_checkpoints_resolve)

    p_aud = sub.add_parser("audit", help="Audit log integrity tools")
    aud_sub = p_aud.add_subparsers(dest="audit_cmd", required=True)
    p_aud_ver = aud_sub.add_parser("verify", help="Verify Blackboard SHA-256 hash chain and oracle MACs")
    p_aud_ver.add_argument("--db", required=True, type=str)
    p_aud_ver.add_argument("--hmac-key-env", type=str, default=None, help="Env var holding mission HMAC key to verify oracle MACs")
    p_aud_ver.set_defaults(func=_cmd_audit_verify)

    p_rep = sub.add_parser("report", help="Export mission report (markdown, json, sarif)")
    p_rep.add_argument("--db", required=True, type=str)
    p_rep.add_argument("--mission", required=True, type=str)
    p_rep.add_argument("--format", default="markdown", choices=["markdown", "json", "sarif"])
    p_rep.add_argument("--output", type=str, default=None)
    p_rep.set_defaults(func=_cmd_report)

    p_roe = sub.add_parser("roe", help="Rules of Engagement signing utilities")
    roe_sub = p_roe.add_subparsers(dest="roe_cmd", required=True)
    p_roe_sign = roe_sub.add_parser("sign", help="Sign a roe.yaml file with HMAC-SHA256")
    p_roe_sign.add_argument("--roe", required=True, type=str)
    p_roe_sign.add_argument("--out", required=True, type=str)
    p_roe_sign.add_argument("--hmac-key-env", required=True, type=str)
    p_roe_sign.add_argument("--window-days", type=int, default=None, help="Set relative authorization window (now .. now + N days)")
    p_roe_sign.set_defaults(func=_cmd_roe_sign)

    p_mcp = sub.add_parser("mcp", help="Run the pure-stdlib JSON-RPC 2.0 MCP stdio server for Claude Code / Cursor")
    p_mcp.set_defaults(func=_cmd_mcp)

    p_chains = sub.add_parser("chains", help="List or validate pluggable YAML attack-chain playbooks")
    p_chains.add_argument("action", choices=["list", "validate"])
    p_chains.add_argument("--chains-dir", action="append", default=[], help="Additional user chain playbook directory")
    p_chains.set_defaults(func=_cmd_chains)

    p_hunt = sub.add_parser("hunt", help="Proactive white-box hunt: Context Graph + chains + invariants + CVE reachability + Red-vs-Skeptic arena")
    p_hunt.add_argument("target", nargs="?", default=".", help="Target repository path (default: .)")
    p_hunt.add_argument("--chains-dir", action="append", default=[], help="Additional user chain playbook directory")
    p_hunt.add_argument("--invariants", type=str, default=None, help="Optional architectural invariants YAML file")
    p_hunt.add_argument("--osv-dir", type=str, default=None, help="Offline directory of OSV JSON advisories")
    p_hunt.add_argument("--osv-online", action="store_true", help="Explicit opt-in HTTPS query to api.osv.dev")
    p_hunt.add_argument("--models", type=str, default=None, help="Optional models.yaml to enable Red-vs-Skeptic AI arena")
    p_hunt.add_argument("--red-profile", type=str, default="deep_reasoning", help="Model profile for Red-Team hypothesis")
    p_hunt.add_argument("--skeptic-profile", type=str, default="reviewer_fast", help="Model profile for Skeptic falsification")
    p_hunt.add_argument("--max-budget-usd", type=float, default=2.0, help="Hard USD budget cap for arena calls")
    p_hunt.add_argument("--json", dest="json_output", action="store_true", help="Print JSON report")
    p_hunt.set_defaults(func=_cmd_hunt)

    p_watch = sub.add_parser("watch", help="Incremental proactive watch cycle persisting seen finding fingerprints in SQLite")
    p_watch.add_argument("target", nargs="?", default=".", help="Target repository path (default: .)")
    p_watch.add_argument("--state-db", required=True, type=str, help="SQLite DB storing seen finding fingerprints")
    p_watch.add_argument("--once", action="store_true", help="Run a single watch cycle and exit")
    p_watch.add_argument("--chains-dir", action="append", default=[], help="Additional user chain playbook directory")
    p_watch.add_argument("--invariants", type=str, default=None, help="Optional architectural invariants YAML file")
    p_watch.add_argument("--osv-dir", type=str, default=None, help="Offline directory of OSV JSON advisories")
    p_watch.add_argument("--osv-online", action="store_true", help="Explicit opt-in HTTPS query to api.osv.dev")
    p_watch.add_argument("--models", type=str, default=None, help="Optional models.yaml to enable Red-vs-Skeptic AI arena")
    p_watch.add_argument("--red-profile", type=str, default="deep_reasoning")
    p_watch.add_argument("--skeptic-profile", type=str, default="reviewer_fast")
    p_watch.add_argument("--max-budget-usd", type=float, default=2.0)
    p_watch.add_argument("--json", dest="json_output", action="store_true", help="Print JSON report")
    p_watch.set_defaults(func=_cmd_watch)

    return parser


def main(argv: list[str] | None = None) -> int:
    from jamie.checkpoints.manager import CheckpointError
    from jamie.core.blackboard import ChainTamperError, UnauthorizedEventWriterError
    from jamie.models.router import ModelConfigError
    from jamie.policy.gateway import PolicyViolationError
    from jamie.policy.roe import RoEValidationError

    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (
        RoEValidationError,
        PolicyViolationError,
        CheckpointError,
        UnauthorizedEventWriterError,
        ChainTamperError,
        ModelConfigError,
        FileNotFoundError,
        ValueError,
    ) as exc:
        print(json.dumps({"error": str(exc), "type": type(exc).__name__}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
