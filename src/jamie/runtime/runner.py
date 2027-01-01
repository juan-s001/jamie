"""End-to-end mission runner coordinating modular stage helpers in `jamie.runtime.stages`."""

from __future__ import annotations

import json
import secrets
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from jamie.agents.loader import AgentSpec, load_agent_specs
from jamie.agents.phase1 import AdvisoryManagerAgent, SecurityEngineerAgent, SweAgent
from jamie.agents.quality_engineer import QualityEngineerAgent
from jamie.agents.systems_engineer import SecuritySystemsEngineerAgent
from jamie.checkpoints.manager import CheckpointError, CheckpointManager
from jamie.core.artifacts import ArtifactStore
from jamie.core.blackboard import Blackboard, compute_key_commitment, derive_oracle_secret
from jamie.core.schemas import (
    CheckpointAction,
    CheckpointId,
    EventType,
    FindingState,
    MissionState,
    StrictModel,
)
from jamie.core.state_machine import DeterministicOrchestrator
from jamie.core.worktree import PathGuardViolationError, normalize_posix_path, validate_patch_candidate_paths
from jamie.models.redactor import Redactor, SecretsVault
from jamie.models.router import ModelRouter, load_models_config
from jamie.oracles.runner import ReplayOracle, TestOracle, VerificationOracle
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import (
    RoEConfig,
    RoEValidationError,
    load_roe,
    repo_in_scope,
    sign_roe_hmac,
    verify_roe_authorization,
)
from jamie.reporting.exporter import export_report
from jamie.runtime.stages.mission_stages import (
    blue_team_rule_for_cwe,
    parse_reviewer_response,
    raise_review_checkpoints,
    read_code_snippet,
    resolve_role_profile,
    run_detection_stage,
    run_discovery_stage,
    run_llm_triage_stage,
)
from jamie.runtime.stages.resume_stages import (
    _build_finding_context,
    _safe_git_changed_files,
    compute_verifier_provenance,
    finding_still_present_in_repo,
    run_active_defense_stage,
    run_patch_stage,
    run_replay_stage,
    run_verify_stage,
)

# Re-export helpers for callers/tests importing them from `jamie.runtime.runner`.
_resolve_role_profile = resolve_role_profile
_parse_reviewer_response = parse_reviewer_response
_read_code_snippet = read_code_snippet
_blue_team_rule_for_cwe = blue_team_rule_for_cwe
_compute_verifier_provenance = compute_verifier_provenance
_finding_still_present_in_repo = finding_still_present_in_repo


class MissionRunSummary(StrictModel):
    mission_id: str
    status: str
    dry_run: bool
    target_repo: str
    candidates_found: int
    iac_findings: int
    prioritized_endpoints: list[str]
    quality_passed: bool
    complexity_hotspots: list[str] = []
    detection_rules_passed: int = 0
    llm_calls: int
    llm_cost_usd: float
    models_used_by_role: dict[str, str] = {}
    pending_checkpoints: list[str]
    audit_chain_events: int


class MissionResumeSummary(StrictModel):
    mission_id: str
    status: str
    findings_processed: int
    findings_verified: int
    findings_patched: int
    findings_replay_blocked: int
    findings_closed: int
    findings_aborted: int
    findings_awaiting_evidence: int = 0
    llm_patches_attempted: int = 0
    llm_patches_blocked: int = 0
    active_defense_applied: int = 0
    active_defense_dry_runs: int = 0
    audit_chain_events: int


def _resolve_configs_dir(configs_dir: Path | None) -> Path:
    repo_configs = Path(__file__).resolve().parents[3] / "configs"
    pkg_configs = Path(__file__).resolve().parents[1] / "bundled_configs"
    return configs_dir or (repo_configs if (repo_configs / "core").is_dir() else pkg_configs)


def run_mission(
    *,
    roe_path: Path,
    db_path: Path,
    target_repo: Path | None = None,
    models_path: Path | None = None,
    configs_dir: Path | None = None,
    telemetry_corpus_path: Path | None = None,
    llm_profile: str = "fast_structured",
    dry_run: bool = False,
    hmac_key: str | None = None,
) -> MissionRunSummary:
    """Execute a Jamie mission with fail-closed RoE checks, multi-role ModelRouter, and Blue Team detection."""
    roe = load_roe(roe_path)
    resolved_target = target_repo or (Path(roe.scope.repos[0]) if roe.scope.repos else Path("."))
    if not dry_run:
        verify_roe_authorization(roe, hmac_key=hmac_key)
        base_dirs = [roe_path.resolve().parent, roe_path.resolve().parent.parent]
        if not repo_in_scope(resolved_target, roe, base_dirs=base_dirs):
            raise RoEValidationError(
                f"Target repository {resolved_target} is outside authorized roe.scope.repos ({roe.scope.repos})"
            )

    default_configs = _resolve_configs_dir(configs_dir)
    agent_specs: dict[str, AgentSpec] = (
        load_agent_specs(default_configs, enabled_optional=roe.autonomy.optional_agents)
        if (default_configs / "core").is_dir()
        else {}
    )
    oracle_secret: bytes | None = None
    key_commitment: str | None = None
    if not dry_run:
        oracle_secret = derive_oracle_secret(hmac_key, roe.mission_id) if hmac_key else secrets.token_bytes(32)
        key_commitment = compute_key_commitment(hmac_key, roe.mission_id) if hmac_key else None

    bb = Blackboard(db_path, oracle_secret=oracle_secret)
    try:
        vault = SecretsVault(mission_id=roe.mission_id, blackboard=bb)
        redactor = Redactor.from_context(vault=vault, scope_urls=roe.scope.urls)
        policy = PolicyEngine(roe, blackboard=bb, hmac_key=hmac_key)
        cp_mgr = CheckpointManager(bb, mission_id=roe.mission_id, require_signed_approvals=(not dry_run))
        orch = DeterministicOrchestrator(
            bb, mission_id=roe.mission_id, tier=roe.autonomy.tier, max_retries_per_finding=roe.budgets.max_retries_per_finding
        )
        init_payload: dict[str, object] = {
            "dry_run": dry_run,
            "target_repo": str(resolved_target),
            "oracle_mac_required": not dry_run,
            "signed_approvals_required": not dry_run,
        }
        if key_commitment is not None:
            init_payload["hmac_key_commitment"] = key_commitment
        orch.initialize_mission(payload=init_payload)
        orch.transition_mission(MissionState.PREFLIGHT, reason="roe_loaded")
        orch.transition_mission(MissionState.RUNNING, reason="preflight_passed")

        candidates, iac_count, prioritized, quality_ok, hotspots = run_discovery_stage(
            roe=roe, resolved_target=resolved_target, bb=bb, policy=policy, oracle_secret=oracle_secret
        )
        detection_passed = run_detection_stage(
            roe=roe,
            candidates=candidates,
            bb=bb,
            policy=policy,
            oracle_secret=oracle_secret,
            default_configs=default_configs,
            telemetry_corpus_path=telemetry_corpus_path,
        )
        llm_calls = 0
        llm_cost = 0.0
        models_used: dict[str, str] = {}
        reviewer_verdicts: dict[str, tuple[bool, list[str]]] = {}
        if models_path is not None and not dry_run and candidates:
            llm_calls, llm_cost, models_used, reviewer_verdicts = run_llm_triage_stage(
                roe=roe,
                resolved_target=resolved_target,
                candidates=candidates,
                iac_count=iac_count,
                models_path=models_path,
                llm_profile=llm_profile,
                agent_specs=agent_specs,
                bb=bb,
                policy=policy,
                redactor=redactor,
                vault=vault,
            )

        pending_cp_ids: list[str] = []
        if candidates and not dry_run:
            pending_cp_ids = raise_review_checkpoints(
                roe=roe, candidates=candidates, cp_mgr=cp_mgr, reviewer_verdicts=reviewer_verdicts
            )
            orch = DeterministicOrchestrator.resume_from_blackboard(bb, roe.mission_id)
            orch.transition_mission(MissionState.PAUSED_ON_CHECKPOINT, reason="awaiting_human_review")
            final_status = MissionState.PAUSED_ON_CHECKPOINT.value
        else:
            orch = DeterministicOrchestrator.resume_from_blackboard(bb, roe.mission_id)
            orch.transition_mission(MissionState.COMPLETED, reason="dry_run_or_no_candidates")
            final_status = MissionState.COMPLETED.value

        AdvisoryManagerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy).summarize_mission()
        verified_events = bb.verify_chain(oracle_secret=oracle_secret)
        return MissionRunSummary(
            mission_id=roe.mission_id,
            status=final_status,
            dry_run=dry_run,
            target_repo=str(resolved_target),
            candidates_found=len(candidates),
            iac_findings=iac_count,
            prioritized_endpoints=prioritized,
            quality_passed=quality_ok,
            complexity_hotspots=hotspots,
            detection_rules_passed=detection_passed,
            llm_calls=llm_calls,
            llm_cost_usd=round(llm_cost, 6),
            models_used_by_role=models_used,
            pending_checkpoints=pending_cp_ids,
            audit_chain_events=verified_events,
        )
    finally:
        bb.close()


def _propose_and_apply_llm_patch(
    *,
    router: ModelRouter,
    profile: str,
    redactor: Redactor,
    repo_root: Path,
    cand_file: str,
    cand_cwe: str,
    cand_line: int,
    cand_title: str,
) -> tuple[bool, str]:
    """Request a scoped JSON patch from `ModelRouter`, enforce SWE path guards BEFORE writing, and apply in worktree."""
    if not cand_file:
        return False, "No candidate file path available for LLM patching"
    repo_resolved = repo_root.resolve()
    target_path = (repo_resolved / cand_file).resolve()
    if not target_path.is_relative_to(repo_resolved) or not target_path.is_file():
        return False, f"Candidate file {cand_file!r} is missing or outside target repo"

    redacted_src = redactor.redact_for_cloud(target_path.read_text(encoding="utf-8", errors="replace"))
    system_prompt = (
        "You are Jamie's SWE Remediation Agent. Return ONLY a strict JSON object with keys "
        '"file_path" (relative POSIX path matching the target file) and "replacement_content" '
        "(complete updated file content fixing the vulnerability). Do not modify test files, CI files, or configs."
    )
    user_prompt = f"Fix {cand_cwe} ({cand_title}) near line {cand_line} in `{cand_file}`.\n\nCurrent file content (redacted):\n```python\n{redacted_src[:6000]}\n```"
    try:
        resp = router.complete_sync(profile_name=profile, system_prompt=system_prompt, user_prompt=user_prompt, actor="agent.swe")
    except Exception as exc:  # noqa: BLE001 — model transport boundary fails closed
        return False, f"ModelRouter error: {exc}"

    cleaned = resp.content.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if len(lines) >= 3 and lines[-1].strip().startswith("```"):
            cleaned = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        return False, "LLM patch response was not valid JSON (fail-closed)"
    if not isinstance(parsed, dict):
        return False, "LLM patch response must be a JSON object (fail-closed)"
    proposed_file = parsed.get("file_path")
    replacement = parsed.get("replacement_content")
    if not isinstance(proposed_file, str) or not isinstance(replacement, str) or not replacement.strip():
        return False, "LLM patch JSON missing non-empty 'file_path' or 'replacement_content'"
    try:
        norm_proposed = validate_patch_candidate_paths([proposed_file])[0]
        norm_expected = normalize_posix_path(cand_file)
    except PathGuardViolationError as exc:
        return False, f"Blocked by SWE path guard: {exc}"
    if norm_proposed != norm_expected:
        return False, f"Blocked out-of-scope edit: proposed {norm_proposed!r} != candidate {norm_expected!r}"
    dest = (repo_resolved / norm_proposed).resolve()
    if not dest.is_relative_to(repo_resolved):
        return False, f"Blocked path traversal outside repo: {norm_proposed!r}"
    dest.write_text(replacement, encoding="utf-8")
    return True, f"Applied LLM-proposed patch to {norm_proposed} via profile {profile}"


def _init_optional_patch_router(
    models_path: Path | None,
    llm_profile: str,
    roe: RoEConfig,
    redactor: Redactor,
    vault: SecretsVault,
    bb: Blackboard,
) -> tuple[ModelRouter | None, str]:
    if models_path is None:
        return None, llm_profile
    models_cfg = load_models_config(models_path)
    router = ModelRouter(models_cfg, mission_id=roe.mission_id, redactor=redactor, vault=vault, blackboard=bb)
    selected = llm_profile if llm_profile in models_cfg.profiles else next(iter(models_cfg.profiles.keys()))
    return router, selected


def _process_one_cp4_finding(
    *,
    cp: object,
    orch: DeterministicOrchestrator,
    bb: Blackboard,
    roe: RoEConfig,
    finding_meta: dict[str, dict[str, object]],
    resolved_target: Path,
    py_files: list[Path],
    changed: set[str],
    counts: dict[str, int],
    ver_oracle: VerificationOracle,
    test_oracle: TestOracle,
    replay_oracle: ReplayOracle,
    swe: SweAgent,
    qe: QualityEngineerAgent,
    redactor: Redactor,
    models_router: ModelRouter | None,
    selected_profile: str,
    oracle_secret: bytes | None,
    verify_cmd: list[str] | None,
    test_cmd: list[str] | None,
    verification_probe: object | None,
) -> tuple[DeterministicOrchestrator, set[str]]:
    fid = str(getattr(cp, "finding_id"))
    proj = orch.mission.findings.get(fid)
    if proj is None or proj.state != FindingState.CANDIDATE:
        return orch, changed
    counts["processed"] += 1
    action = getattr(cp, "action")
    if action in (CheckpointAction.ABORT, CheckpointAction.ACCEPT_RISK):
        orch.transition_finding(fid, FindingState.REJECTED, guard="cp4_rejected", reason=getattr(cp, "note") or "")
        counts["aborted"] += 1
        return orch, changed
    if action != CheckpointAction.APPROVE:
        return orch, changed
    meta = finding_meta.get(fid, {})
    f_env, info = _build_finding_context(fid, meta)
    if roe.autonomy.tier == 1:
        orch.transition_finding(fid, FindingState.UNVERIFIED_PROPOSAL, guard="tier1_proposal")
        orch.transition_finding(fid, FindingState.AWAITING_APPROVAL, guard="proposal_ready")
        counts["awaiting"] += 1
        return orch, changed

    orch, outcome = run_verify_stage(
        orch=orch, bb=bb, mission_id=roe.mission_id, info=info, meta=meta, finding_env=f_env,
        resolved_target=resolved_target, ver_oracle=ver_oracle, test_oracle=test_oracle,
        verify_cmd=verify_cmd, verification_probe=verification_probe,
    )
    if outcome != "verified":
        counts["awaiting" if outcome == "awaiting" else "aborted"] += 1
        return orch, changed
    counts["verified"] += 1

    orch, patched_ok, att, blk, changed = run_patch_stage(
        orch=orch, bb=bb, mission_id=roe.mission_id, info=info, resolved_target=resolved_target,
        py_files=py_files, real_changed_files=changed, swe=swe, qe=qe, redactor=redactor,
        models_router=models_router, selected_patch_profile=selected_profile,
        propose_llm_patch_fn=_propose_and_apply_llm_patch,
    )
    counts["llm_att"] += att
    counts["llm_blk"] += blk
    if not patched_ok:
        counts["awaiting"] += 1
        return orch, changed
    counts["patched"] += 1

    known_funcs = {
        str(m.get("function_name"))
        for m in finding_meta.values()
        if m.get("file_path") == info["file_path"]
        and m.get("cwe") == info["cwe"]
        and m.get("sink_symbol") == info["sink_symbol"]
        and m.get("function_name")
    }
    orch, closed_ok = run_replay_stage(
        orch=orch, bb=bb, mission_id=roe.mission_id, info=info, finding_env=f_env,
        resolved_target=resolved_target, oracle_secret=oracle_secret,
        replay_oracle=replay_oracle, test_oracle=test_oracle, test_cmd=test_cmd,
        known_function_names=known_funcs,
    )
    if closed_ok:
        counts["replay_blocked"] += 1
        counts["closed"] += 1
    else:
        counts["awaiting"] += 1
    return orch, changed


def resume_mission(
    *,
    roe_path: Path,
    db_path: Path,
    target_repo: Path | None = None,
    models_path: Path | None = None,
    llm_profile: str = "code_precision",
    hmac_key: str | None = None,
    dry_run: bool = False,
    verify_cmd: list[str] | None = None,
    test_cmd: list[str] | None = None,
    verification_probe: object | None = None,
    defense_executor: object | None = None,
) -> MissionResumeSummary:
    """Resume a paused mission after signed CP-4 approvals using real evidence and fail-closed stages."""
    roe = load_roe(roe_path)
    resolved_target = target_repo or (Path(roe.scope.repos[0]) if roe.scope.repos else Path("."))
    if not dry_run:
        verify_roe_authorization(roe, hmac_key=hmac_key)
        base_dirs = [roe_path.resolve().parent, roe_path.resolve().parent.parent]
        if not repo_in_scope(resolved_target, roe, base_dirs=base_dirs):
            raise RoEValidationError(
                f"Target repository {resolved_target} is outside authorized roe.scope.repos ({roe.scope.repos})"
            )

    oracle_secret = derive_oracle_secret(hmac_key, roe.mission_id) if (not dry_run and hmac_key) else None
    bb = Blackboard(db_path, oracle_secret=oracle_secret)
    try:
        vault = SecretsVault(mission_id=roe.mission_id, blackboard=bb)
        redactor = Redactor.from_context(vault=vault, scope_urls=roe.scope.urls)
        policy = PolicyEngine(roe, blackboard=bb, hmac_key=hmac_key)
        artifacts = ArtifactStore(db_path.parent / "artifacts")
        cp_mgr = CheckpointManager(bb, mission_id=roe.mission_id, require_signed_approvals=(not dry_run))

        pending_cp4 = [cp for cp in cp_mgr.list_checkpoints(pending_only=True) if cp.checkpoint_type == CheckpointId.CP_4]
        if pending_cp4:
            raise CheckpointError(f"Mission {roe.mission_id!r} still has {len(pending_cp4)} pending CP-4 checkpoint(s); resolve them before resuming")

        orch = DeterministicOrchestrator.resume_from_blackboard(bb, roe.mission_id)
        if orch.mission.state == MissionState.PAUSED_ON_CHECKPOINT:
            orch.transition_mission(MissionState.RUNNING, reason="cp4_checkpoints_resolved")

        finding_meta = {
            ev.finding_id: dict(ev.payload)
            for ev in bb.list_events(mission_id=roe.mission_id)
            if ev.event_type == EventType.CANDIDATE_CREATED and ev.finding_id
        }
        ver_oracle = VerificationOracle(mission_id=roe.mission_id, blackboard=bb, artifacts=artifacts, redactor=redactor, oracle_secret=oracle_secret)
        test_oracle = TestOracle(artifacts=artifacts, redactor=redactor)
        replay_oracle = ReplayOracle()
        swe = SweAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
        qe = QualityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy, oracle_secret=oracle_secret)
        models_router, selected_profile = _init_optional_patch_router(models_path, llm_profile, roe, redactor, vault, bb)
        py_files = sorted(resolved_target.rglob("*.py")) if resolved_target.exists() else []
        changed = _safe_git_changed_files(resolved_target)
        counts = {"processed": 0, "verified": 0, "patched": 0, "replay_blocked": 0, "closed": 0, "aborted": 0, "awaiting": 0, "llm_att": 0, "llm_blk": 0}

        resolved_cp4 = [
            cp for cp in cp_mgr.list_checkpoints(pending_only=False)
            if cp.checkpoint_type == CheckpointId.CP_4 and cp.status == "RESOLVED" and cp.finding_id
        ]
        for cp in resolved_cp4:
            orch, changed = _process_one_cp4_finding(
                cp=cp, orch=orch, bb=bb, roe=roe, finding_meta=finding_meta, resolved_target=resolved_target,
                py_files=py_files, changed=changed, counts=counts, ver_oracle=ver_oracle, test_oracle=test_oracle,
                replay_oracle=replay_oracle, swe=swe, qe=qe, redactor=redactor, models_router=models_router,
                selected_profile=selected_profile, oracle_secret=oracle_secret, verify_cmd=verify_cmd,
                test_cmd=test_cmd, verification_probe=verification_probe,
            )

        applied, dry_runs = run_active_defense_stage(
            roe=roe, hmac_key=hmac_key, bb=bb, cp_mgr=cp_mgr, defense_executor=defense_executor
        )
        final_state = MissionState.PAUSED_ON_CHECKPOINT if counts["awaiting"] > 0 else MissionState.COMPLETED
        orch.transition_mission(
            final_state, reason="awaiting_real_verification_or_patch" if counts["awaiting"] > 0 else "closed_loop_resume_completed"
        )
        AdvisoryManagerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy).summarize_mission()
        verified_events = bb.verify_chain(oracle_secret=oracle_secret)
        return MissionResumeSummary(
            mission_id=roe.mission_id,
            status=final_state.value,
            findings_processed=counts["processed"],
            findings_verified=counts["verified"],
            findings_patched=counts["patched"],
            findings_replay_blocked=counts["replay_blocked"],
            findings_closed=counts["closed"],
            findings_aborted=counts["aborted"],
            findings_awaiting_evidence=counts["awaiting"],
            llm_patches_attempted=counts["llm_att"],
            llm_patches_blocked=counts["llm_blk"],
            active_defense_applied=applied,
            active_defense_dry_runs=dry_runs,
            audit_chain_events=verified_events,
        )
    finally:
        bb.close()


def run_demo(*, output_dir: Path, target_repo: Path | None = None) -> dict[str, object]:
    """Run a zero-config deterministic demo mission (zero API keys, zero Docker) and write report.md + report.sarif."""
    output_dir.mkdir(parents=True, exist_ok=True)
    repo_root = Path(__file__).resolve().parents[3]
    demo_target = target_repo or (repo_root / "lab" / "app" if (repo_root / "lab" / "app").is_dir() else output_dir / "demo_target")
    if target_repo is None and not (repo_root / "lab" / "app").is_dir():
        demo_target.mkdir(parents=True, exist_ok=True)
        (demo_target / "app.py").write_text(
            "def get_record(cur, rec_id):\n    return cur.execute(f'SELECT * FROM records WHERE id = {rec_id}')\n",
            encoding="utf-8",
        )
    demo_secret = secrets.token_hex(16)
    now = datetime.now(UTC)
    mission_id = "jamie-demo"
    roe_dict: dict[str, object] = {
        "version": "1.0",
        "mission_id": mission_id,
        "authorization": {
            "asset_owner": "Jamie Local Demo",
            "contact": "demo@localhost",
            "window_utc": {
                "start": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "end": (now + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            "legal_basis": "Local isolated demo",
            "signature": {"scheme": "hmac-sha256", "signer": "jamie-demo", "value": ""},
        },
        "scope": {"repos": [str(demo_target.resolve())], "urls": []},
        "autonomy": {"tier": 2, "checkpoint_timeout_s": 300, "optional_agents": []},
        "budgets": {"max_cost_usd_mission": 0.0, "max_retries_per_finding": 2},
    }
    auth_dict = roe_dict["authorization"]
    assert isinstance(auth_dict, dict) and isinstance(auth_dict["signature"], dict)
    auth_dict["signature"]["value"] = sign_roe_hmac(roe_dict, demo_secret)
    roe_path = output_dir / "roe.demo.yaml"
    roe_path.write_text(yaml.safe_dump(roe_dict, sort_keys=False), encoding="utf-8")
    db_path = output_dir / "jamie_demo.db"
    if db_path.exists():
        db_path.unlink()

    summary = run_mission(roe_path=roe_path, db_path=db_path, target_repo=demo_target, dry_run=False, hmac_key=demo_secret)
    bb = Blackboard(db_path)
    try:
        bb.verify_chain(hmac_key=demo_secret)
        md_text = export_report(bb, mission_id=mission_id, fmt="markdown")
        sarif_text = export_report(bb, mission_id=mission_id, fmt="sarif")
    finally:
        bb.close()
    report_md = output_dir / "report.md"
    report_sarif = output_dir / "report.sarif"
    report_md.write_text(md_text, encoding="utf-8")
    report_sarif.write_text(sarif_text, encoding="utf-8")
    return {
        "mission_id": summary.mission_id,
        "status": summary.status,
        "target_repo": str(demo_target),
        "candidates_found": summary.candidates_found,
        "iac_findings": summary.iac_findings,
        "detection_rules_passed": summary.detection_rules_passed,
        "quality_passed": summary.quality_passed,
        "pending_checkpoints": summary.pending_checkpoints,
        "audit_chain_events": summary.audit_chain_events,
        "audit_chain_valid": True,
        "report_md": str(report_md),
        "report_sarif": str(report_sarif),
        "db_path": str(db_path),
    }


_SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_CWE_DEFAULT_SEVERITY: dict[str, str] = {
    "CWE-78": "high", "CWE-89": "high", "CWE-94": "high", "CWE-502": "high",
    "CWE-22": "high", "CWE-639": "medium", "CWE-862": "medium", "CWE-918": "medium",
}


def run_scan(target_repo: Path, *, sast_backend: str = "builtin", fail_on: str = "high") -> dict[str, object]:
    """Zero-config DevSecOps scan (no roe.yaml, no --db, no API keys) with SARIF 2.1.0 & severity gate."""
    resolved = target_repo.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target_repo}")
    if fail_on not in ("none", "low", "medium", "high", "critical"):
        raise ValueError(f"Unsupported fail_on threshold: {fail_on!r}")
    now = datetime.now(UTC)
    mission_id = "jamie-scan"
    roe = RoEConfig.model_validate({
        "version": "1.0",
        "mission_id": mission_id,
        "authorization": {
            "asset_owner": "Local DevSecOps Scan",
            "contact": "scan@localhost",
            "window_utc": {
                "start": (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "end": (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            "legal_basis": "Local static scan",
            "signature": {"scheme": "hmac-sha256", "signer": "local-scan", "value": ""},
        },
        "scope": {"repos": [str(resolved)], "urls": []},
        "autonomy": {"tier": 1, "checkpoint_timeout_s": 60, "optional_agents": []},
        "budgets": {"max_cost_usd_mission": 0.0, "max_retries_per_finding": 1},
    })
    with tempfile.TemporaryDirectory(prefix="jamie-scan-") as tmp:
        bb = Blackboard(Path(tmp) / "scan.sqlite")
        try:
            policy = PolicyEngine(roe, blackboard=bb)
            orch = DeterministicOrchestrator(bb, mission_id=mission_id, tier=1)
            orch.initialize_mission(payload={"dry_run": True, "target_repo": str(resolved)})
            orch.transition_mission(MissionState.PREFLIGHT, reason="scan_init")
            orch.transition_mission(MissionState.RUNNING, reason="scan_started")
            cands = SecurityEngineerAgent(mission_id=mission_id, blackboard=bb, policy=policy).scan_repository(
                resolved, sast_backend=sast_backend
            )
            iac_res = SecuritySystemsEngineerAgent(mission_id=mission_id, blackboard=bb, policy=policy).evaluate_iac(resolved)
            iac_items = [
                {"rule_id": f.rule_id, "severity": f.severity.lower(), "file_path": f.file_path, "message": f.message}
                for f in iac_res.findings
            ]
            finding_items: list[dict[str, object]] = [
                {
                    "finding_id": c.finding_id,
                    "cwe": c.cwe or "JAMIE-FINDING",
                    "severity": (c.severity or _CWE_DEFAULT_SEVERITY.get(c.cwe or "", "medium")).lower(),
                    "title": c.title,
                    "file_path": c.file_path,
                    "line_start": c.line_number,
                }
                for c in cands
            ]
            by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for item in finding_items + iac_items:
                s = str(item["severity"]).lower()
                if s in by_sev:
                    by_sev[s] += 1
            threshold = _SEVERITY_RANK.get(fail_on, 999)
            gate_passed = fail_on == "none" or sum(v for k, v in by_sev.items() if _SEVERITY_RANK[k] >= threshold) == 0
            return {
                "target": str(resolved),
                "sast_backend": sast_backend,
                "fail_on": fail_on,
                "gate_passed": gate_passed,
                "exit_code": 0 if gate_passed else 2,
                "total_findings": len(finding_items) + len(iac_items),
                "by_severity": by_sev,
                "findings": finding_items,
                "iac_findings": iac_items,
                "sarif": export_report(bb, mission_id=mission_id, fmt="sarif"),
            }
        finally:
            bb.close()
