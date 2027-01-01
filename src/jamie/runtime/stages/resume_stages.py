"""Focused stage helpers extracted from `resume_mission` to keep every function below CC 20."""

from __future__ import annotations

import hashlib
import json
import secrets
import subprocess
from pathlib import Path
from typing import Any

from jamie.agents.phase1 import SweAgent
from jamie.agents.quality_engineer import QualityEngineerAgent
from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointAction, CheckpointId, EventType, FindingState
from jamie.core.state_machine import DeterministicOrchestrator
from jamie.core.worktree import git_changed_files, git_file_has_substantive_diff
from jamie.defense.active import ActiveDefenseController, SignedPlaybook, TelemetrySignal
from jamie.models.redactor import Redactor
from jamie.models.router import ModelRouter
from jamie.oracles.predicates import PredicateVerdict
from jamie.oracles.runner import ReplayOracle, TestOracle, VerificationOracle
from jamie.policy.roe import RoEConfig


def compute_verifier_provenance(rendered_cmd: list[str], cwd: Path) -> tuple[str, str | None]:
    """Return (cmd_sha256, script_sha256) binding verifier invocation and script file into audit events."""
    cmd_sha = hashlib.sha256(json.dumps(rendered_cmd, separators=(",", ":")).encode("utf-8")).hexdigest()
    script_sha: str | None = None
    for candidate_arg in rendered_cmd[1:] + rendered_cmd[:1]:
        if not candidate_arg or candidate_arg.startswith("-"):
            continue
        p = Path(candidate_arg)
        resolved = p if p.is_absolute() else (cwd / p)
        try:
            if resolved.is_file():
                script_sha = hashlib.sha256(resolved.read_bytes()).hexdigest()
                break
        except OSError:
            continue
    return cmd_sha, script_sha


def finding_still_present_in_repo(
    repo_root: Path,
    *,
    file_path: str,
    cwe: str,
    sink_symbol: str,
    function_name: str = "",
    known_function_names: set[str] | None = None,
) -> bool:
    """Re-run deterministic AST SAST / route discovery and fail closed if the sink persists or moved to a new function."""
    from jamie.agents.ast_routes import discover_python_routes
    from jamie.agents.ast_sast import scan_python_ast_sast

    if cwe == "CWE-862":
        return any(
            r.file_path == file_path and r.function_name == sink_symbol and not r.has_auth_decorator
            for r in discover_python_routes(repo_root)
        )
    for sf in scan_python_ast_sast(repo_root):
        if sf.file_path != file_path or sf.cwe != cwe:
            continue
        if sink_symbol and sf.sink_symbol != sink_symbol:
            continue
        if not function_name or not sf.function_name or sf.function_name == function_name:
            return True
        # Cross-function sink-move guard: if the same (file, cwe, sink) appears in a function
        # that was NOT part of the pre-patch candidate baseline, treat the finding as moved, not fixed!
        if known_function_names is not None and sf.function_name not in known_function_names:
            return True
    return False


def _build_finding_context(fid: str, meta: dict[str, object]) -> tuple[dict[str, str], dict[str, Any]]:
    cand_file = str(meta.get("file_path") or "")
    cand_cwe = str(meta.get("cwe") or "CWE-000")
    cand_sink = str(meta.get("sink_symbol") or "")
    cand_func = str(meta.get("function_name") or "")
    cand_title = str(meta.get("title") or fid)
    cand_line = int(str(meta.get("line_number") or meta.get("line_start") or 1))
    verify_nonce = secrets.token_hex(16)
    env = {
        "JAMIE_FINDING_ID": fid,
        "JAMIE_FINDING_CWE": cand_cwe,
        "JAMIE_FINDING_FILE": cand_file,
        "JAMIE_FINDING_LINE": str(cand_line),
        "JAMIE_FINDING_SINK": cand_sink,
        "JAMIE_FINDING_FUNCTION": cand_func,
        "JAMIE_VERIFY_NONCE": verify_nonce,
    }
    info = {
        "fid": fid,
        "file_path": cand_file,
        "cwe": cand_cwe,
        "sink_symbol": cand_sink,
        "function_name": cand_func,
        "title": cand_title,
        "line_number": cand_line,
        "verify_nonce": verify_nonce,
    }
    return env, info


def _render_verify_command(verify_cmd: list[str], info: dict[str, Any]) -> list[str]:
    if len(verify_cmd) == 1 and Path(verify_cmd[0]).name.lower() in ("true", "true.exe", ":"):
        raise ValueError(
            f"Refusing vacuous no-op --verify-cmd {verify_cmd!r}; supply a real per-finding verifier "
            "script reading JAMIE_FINDING_* & JAMIE_VERIFY_NONCE and emitting "
            "JAMIE_VERIFIED:<JAMIE_FINDING_ID>:<JAMIE_VERIFY_NONCE>"
        )
    placeholders = {
        "{finding_id}": str(info["fid"]),
        "{cwe}": str(info["cwe"]),
        "{file}": str(info["file_path"]),
        "{line}": str(info["line_number"]),
        "{sink}": str(info["sink_symbol"]),
        "{function}": str(info["function_name"]),
        "{verify_nonce}": str(info["verify_nonce"]),
    }
    rendered: list[str] = []
    for tok in verify_cmd:
        out_tok = tok
        for ph, val in placeholders.items():
            out_tok = out_tok.replace(ph, val)
        rendered.append(out_tok)
    return rendered


def run_verify_stage(
    *,
    orch: DeterministicOrchestrator,
    bb: Blackboard,
    mission_id: str,
    info: dict[str, Any],
    meta: dict[str, object],
    finding_env: dict[str, str],
    resolved_target: Path,
    ver_oracle: VerificationOracle,
    test_oracle: TestOracle,
    verify_cmd: list[str] | None,
    verification_probe: object | None,
) -> tuple[DeterministicOrchestrator, str]:
    """Run verification for one finding. Returns (orch, 'verified' | 'rejected' | 'awaiting')."""
    fid = str(info["fid"])
    orch.transition_finding(fid, FindingState.HYPOTHESIS, guard="cp4_approved")
    if verification_probe is None and not verify_cmd:
        orch.transition_finding(
            fid,
            FindingState.NEEDS_HUMAN,
            guard="no_verifier_configured",
            reason="No --verify-cmd or verification_probe supplied; refusing to fabricate verification",
        )
        return orch, "awaiting"

    if callable(verification_probe):
        verdict = verification_probe(fid, meta)
        raw_ev = f"verification_probe:{fid}:{verdict.detail}"
    else:
        assert verify_cmd is not None
        rendered = _render_verify_command(verify_cmd, info)
        cmd_sha, script_sha = compute_verifier_provenance(rendered, resolved_target)
        cmd_res = test_oracle.run_command(rendered, cwd=resolved_target, env=finding_env)
        expected = f"JAMIE_VERIFIED:{fid}:{info['verify_nonce']}"
        attested = any(line.strip() == expected for line in cmd_res.stdout_text.splitlines())
        detail = (
            f"Command {rendered!r} exited 0 for {fid} but did NOT emit required "
            "per-finding challenge-response token JAMIE_VERIFIED:<finding_id>:<nonce> (fail-closed)"
            if (cmd_res.passed and not attested)
            else f"Command {rendered!r} exited with code {cmd_res.returncode} for finding {fid} (nonce_attested={attested})"
        )
        verdict = PredicateVerdict(
            verified=bool(cmd_res.passed and attested),
            predicate_type="command_verifier",
            detail=detail,
            verification_level="command_attested",
            verifier_cmd_sha256=cmd_sha,
            verifier_script_sha256=script_sha,
            nonce_attested=attested,
        )
        raw_ev = f"verify_cmd:{fid}:cmd_sha256={cmd_sha}:script_sha256={script_sha}:rc={cmd_res.returncode}:nonce_attested={attested}"

    ver_oracle.record_verdict(finding_id=fid, verdict=verdict, raw_evidence=raw_ev)
    orch = DeterministicOrchestrator.resume_from_blackboard(bb, mission_id)
    if not verdict.verified:
        orch.transition_finding(fid, FindingState.REJECTED, guard="verification_failed")
        return orch, "rejected"
    orch.transition_finding(fid, FindingState.VERIFIED, guard="oracle_verification_passed")
    return orch, "verified"


def _safe_git_changed_files(repo_root: Path) -> set[str]:
    try:
        return set(git_changed_files(repo_root)) if repo_root.exists() else set()
    except (subprocess.CalledProcessError, FileNotFoundError, OSError):
        return set()


def run_patch_stage(
    *,
    orch: DeterministicOrchestrator,
    bb: Blackboard,
    mission_id: str,
    info: dict[str, Any],
    resolved_target: Path,
    py_files: list[Path],
    real_changed_files: set[str],
    swe: SweAgent,
    qe: QualityEngineerAgent,
    redactor: Redactor,
    models_router: ModelRouter | None,
    selected_patch_profile: str,
    propose_llm_patch_fn: Any,
) -> tuple[DeterministicOrchestrator, bool, int, int, set[str]]:
    """Run substantive-diff patch validation (and optional path-guarded LLM worktree patcher)."""
    fid = str(info["fid"])
    cand_file = str(info["file_path"])
    attempted = blocked = 0
    orch.transition_finding(fid, FindingState.REMEDIATING, guard="remediation_started")

    if cand_file and cand_file not in real_changed_files and models_router is not None:
        attempted = 1
        ok, msg = propose_llm_patch_fn(
            router=models_router,
            profile=selected_patch_profile,
            redactor=redactor,
            repo_root=resolved_target,
            cand_file=cand_file,
            cand_cwe=str(info["cwe"]),
            cand_line=int(info["line_number"]),
            cand_title=str(info["title"]),
        )
        if ok:
            real_changed_files = _safe_git_changed_files(resolved_target)
        else:
            blocked = 1
            bb.append_event(
                mission_id=mission_id,
                actor="policy_engine",
                event_type=EventType.POLICY_VIOLATION_BLOCKED,
                finding_id=fid,
                payload={"reason": msg, "file_path": cand_file},
            )
            orch = DeterministicOrchestrator.resume_from_blackboard(bb, mission_id)

    has_diff = bool(
        cand_file and cand_file in real_changed_files and git_file_has_substantive_diff(resolved_target, cand_file)
    )
    if not has_diff:
        return orch, False, attempted, blocked, real_changed_files

    swe.record_patch_candidate(
        finding_id=fid,
        diff_summary=f"Recorded substantive patch candidate diff touching {cand_file} for {info['cwe']} ({fid})",
        worktree_path=resolved_target,
    )
    if py_files:
        qe.run_quality_gates(files=py_files, finding_id=fid)
    orch = DeterministicOrchestrator.resume_from_blackboard(bb, mission_id)
    orch.transition_finding(fid, FindingState.PATCH_CANDIDATE, guard="patch_candidate_created")
    return orch, True, attempted, blocked, real_changed_files


def run_replay_stage(
    *,
    orch: DeterministicOrchestrator,
    bb: Blackboard,
    mission_id: str,
    info: dict[str, Any],
    finding_env: dict[str, str],
    resolved_target: Path,
    oracle_secret: bytes | None,
    replay_oracle: ReplayOracle,
    test_oracle: TestOracle,
    test_cmd: list[str] | None,
    known_function_names: set[str] | None = None,
) -> tuple[DeterministicOrchestrator, bool]:
    """Run function-scoped AST replay re-scan (and optional test_cmd) and close finding when fixed."""
    fid = str(info["fid"])
    still_vuln = finding_still_present_in_repo(
        resolved_target,
        file_path=str(info["file_path"]),
        cwe=str(info["cwe"]),
        sink_symbol=str(info["sink_symbol"]),
        function_name=str(info["function_name"]),
        known_function_names=known_function_names,
    )
    tests_ok = test_oracle.run_command(test_cmd, cwd=resolved_target, env=finding_env).passed if test_cmd else True
    def _probe_fn(variant: str) -> PredicateVerdict:
        return PredicateVerdict(
            verified=(still_vuln or not tests_ok),
            predicate_type="rescan_and_test_replay",
            detail=(
                f"Finding still present or tests failed for {variant[:60]}"
                if (still_vuln or not tests_ok)
                else f"Finding absent in patched code and tests passed for {variant[:60]}"
            ),
        )

    replay_res = replay_oracle.verify_fix(
        base_input=f"{info['cwe']}:{info['file_path']}:{info['line_number']}",
        probe_fn=_probe_fn,
        blackboard=bb,
        mission_id=mission_id,
        finding_id=fid,
        oracle_secret=oracle_secret,
    )
    orch = DeterministicOrchestrator.resume_from_blackboard(bb, mission_id)
    if not replay_res.patch_holds:
        return orch, False
    orch.transition_finding(fid, FindingState.REPLAY_BLOCKED, guard="oracle_replay_passed")
    orch.transition_finding(fid, FindingState.AWAITING_APPROVAL, guard="replay_verified")
    orch.transition_finding(fid, FindingState.CLOSED, guard="cp4_approved")
    return orch, True


def run_active_defense_stage(
    *,
    roe: RoEConfig,
    hmac_key: str | None,
    bb: Blackboard,
    cp_mgr: CheckpointManager,
    defense_executor: object | None,
) -> tuple[int, int]:
    """Run Tier 3 Active Defense playbooks (DRY_RUN unless an explicit executor callable is provided)."""
    if roe.autonomy.tier < 3 or not hmac_key:
        return 0, 0
    controller = ActiveDefenseController(
        mission_id=roe.mission_id,
        autonomy_tier=roe.autonomy.tier,
        blackboard=bb,
        checkpoint_manager=cp_mgr,
        playbook_secret=hmac_key,
    )
    applied = dry_runs = 0
    for cp5 in cp_mgr.list_checkpoints(pending_only=False):
        valid_cp5 = (
            cp5.checkpoint_type == CheckpointId.CP_5
            and cp5.status == "RESOLVED"
            and cp5.action == CheckpointAction.APPROVE
            and isinstance(cp5.metadata.get("playbook"), dict)
            and isinstance(cp5.metadata.get("signals"), list)
        )
        if not valid_cp5:
            continue
        pb = SignedPlaybook.model_validate(cp5.metadata["playbook"])
        sigs = [TelemetrySignal.model_validate(s) for s in cp5.metadata["signals"]]
        if callable(defense_executor):
            controller.execute(playbook=pb, signals=sigs, cp5_checkpoint_id=cp5.checkpoint_id, apply_fn=defense_executor)
            applied += 1
        else:
            controller.simulate_dry_run(playbook=pb, signals=sigs)
            dry_runs += 1
    return applied, dry_runs
