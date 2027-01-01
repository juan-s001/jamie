"""Runnable end-to-end mission runner wiring multi-role ModelRouter, Blue Team detection, and human checkpoints."""

from __future__ import annotations

import json
from pathlib import Path

from jamie.agents.blue_team import BlueTeamAgent
from jamie.agents.loader import AgentSpec, load_agent_specs
from jamie.agents.phase1 import AdvisoryManagerAgent, AdvisoryReviewerAgent, SecurityEngineerAgent
from jamie.agents.quality_engineer import QualityEngineerAgent
from jamie.agents.red_team import RedTeamAgent
from jamie.agents.systems_engineer import SecuritySystemsEngineerAgent
from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointId, EventType, MissionState, StrictModel
from jamie.core.state_machine import DeterministicOrchestrator
from jamie.models.redactor import Redactor, SecretsVault
from jamie.models.router import ModelRouter, ModelsConfig, load_models_config
from jamie.oracles.detection import DetectionRule, load_telemetry_corpus
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import RoEValidationError, load_roe, repo_in_scope, verify_roe_authorization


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


def _resolve_role_profile(
    agent_id: str,
    specs: dict[str, AgentSpec],
    models_cfg: ModelsConfig,
    fallback_profile: str,
) -> str:
    spec = specs.get(agent_id)
    if spec is not None and spec.model_profile in models_cfg.profiles:
        return spec.model_profile
    if fallback_profile in models_cfg.profiles:
        return fallback_profile
    return next(iter(models_cfg.profiles.keys()))


def _parse_reviewer_response(raw_text: str) -> tuple[bool, list[str]]:
    """Fail-closed parser: only explicit JSON `{"concurs": true}` counts as concurrence."""
    cleaned = raw_text.strip()
    if not cleaned:
        return False, ["Empty reviewer response; fail-closed (concurs=False)"]
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if len(lines) >= 3 and lines[-1].strip().startswith("```"):
            cleaned = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        return False, [f"Unparseable reviewer response (fail-closed): {raw_text[:300]}"]
    if not isinstance(parsed, dict) or not isinstance(parsed.get("concurs"), bool):
        return False, [f"Reviewer JSON missing boolean 'concurs' (fail-closed): {raw_text[:300]}"]
    comments = parsed.get("comments")
    comment_list = [str(c) for c in comments] if isinstance(comments, list) and comments else [cleaned[:300]]
    return parsed["concurs"] is True, comment_list


def _read_code_snippet(repo_root: Path, file_path: str, line_number: int, *, radius: int = 8) -> str:
    """Read a bounded code snippet around `file_path:line_number` for specialist review."""
    full_path = (repo_root / file_path).resolve()
    try:
        if not full_path.is_relative_to(repo_root.resolve()) or not full_path.is_file():
            return ""
        lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    start = max(1, line_number - radius)
    end = min(len(lines), line_number + radius)
    return "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1))


_CWE_RULE_SPECS: dict[str, dict[str, str]] = {
    "CWE-862": {"auth_state": "missing_auth", "http_status": "200"},
    "CWE-89": {"query_mode": "interpolated"},
    "CWE-78": {"shell_invoked": "true"},
    "CWE-94": {"eval_sink": "dynamic_eval"},
    "CWE-502": {"deserializer": "unsafe_loader"},
    "CWE-22": {"path_contained": "false"},
}


def _blue_team_rule_for_cwe(cwe: str) -> DetectionRule:
    """Build a CWE-specific detection rule evaluated against the external telemetry corpus."""
    match_fields = _CWE_RULE_SPECS.get(cwe, {"cwe_category": cwe})
    return DetectionRule(
        rule_id=f"DET-{cwe}",
        title=f"Detect anomalous {cwe} telemetry pattern",
        match_fields=match_fields,
    )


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
    resolved_target = target_repo
    if resolved_target is None:
        if roe.scope.repos:
            resolved_target = Path(roe.scope.repos[0])
        else:
            resolved_target = Path(".")

    if not dry_run:
        verify_roe_authorization(roe, hmac_key=hmac_key)
        base_dirs = [roe_path.resolve().parent, roe_path.resolve().parent.parent]
        if not repo_in_scope(resolved_target, roe, base_dirs=base_dirs):
            raise RoEValidationError(
                f"Target repository {resolved_target} is outside authorized roe.scope.repos ({roe.scope.repos})"
            )

    repo_configs = Path(__file__).resolve().parents[3] / "configs"
    pkg_configs = Path(__file__).resolve().parents[1] / "bundled_configs"
    default_configs = configs_dir or (repo_configs if (repo_configs / "core").is_dir() else pkg_configs)
    agent_specs: dict[str, AgentSpec] = (
        load_agent_specs(default_configs, enabled_optional=roe.autonomy.optional_agents)
        if (default_configs / "core").is_dir()
        else {}
    )

    import secrets as _secrets

    from jamie.core.blackboard import compute_key_commitment, derive_oracle_secret

    oracle_secret: bytes | None = None
    key_commitment: str | None = None
    if not dry_run:
        oracle_secret = (
            derive_oracle_secret(hmac_key, roe.mission_id)
            if hmac_key
            else _secrets.token_bytes(32)
        )
        if hmac_key:
            key_commitment = compute_key_commitment(hmac_key, roe.mission_id)
    bb = Blackboard(db_path, oracle_secret=oracle_secret)
    try:
        vault = SecretsVault(mission_id=roe.mission_id, blackboard=bb)
        redactor = Redactor.from_context(vault=vault, scope_urls=roe.scope.urls)
        policy = PolicyEngine(roe, blackboard=bb, hmac_key=hmac_key)
        cp_mgr = CheckpointManager(
            bb,
            mission_id=roe.mission_id,
            require_signed_approvals=(not dry_run),
        )

        orch = DeterministicOrchestrator(
            bb,
            mission_id=roe.mission_id,
            tier=roe.autonomy.tier,
            max_retries_per_finding=roe.budgets.max_retries_per_finding,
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

        # 1. Deterministic discovery, IaC check, attack-surface graph, and AST quality gate
        sse = SecuritySystemsEngineerAgent(
            mission_id=roe.mission_id,
            blackboard=bb,
            policy=policy,
            oracle_secret=oracle_secret,
        )
        iac_res = sse.evaluate_iac(resolved_target) if resolved_target.exists() else None
        iac_count = len(iac_res.findings) if iac_res is not None else 0

        rt = RedTeamAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
        prioritized: list[str] = []
        if resolved_target.exists():
            graph = rt.map_repository_surface(resolved_target)
            plan = rt.plan_campaign(graph)
            prioritized = plan.prioritized_endpoints

        sec = SecurityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
        candidates = sec.scan_repository(resolved_target) if resolved_target.exists() else []

        py_files = sorted(resolved_target.rglob("*.py")) if resolved_target.exists() else []
        qe = QualityEngineerAgent(
            mission_id=roe.mission_id,
            blackboard=bb,
            policy=policy,
            oracle_secret=oracle_secret,
        )
        quality_report = (
            qe.run_quality_gates(files=py_files, base_dir=resolved_target) if py_files else None
        )
        quality_ok = quality_report.passed if quality_report is not None else True
        hotspot_labels: list[str] = []
        if quality_report is not None and quality_report.hotspots:
            from jamie.graph.surface import SurfaceEdge, SurfaceNode

            for h in quality_report.hotspots[:15]:
                label = f"{h.file_path}:{h.function_name}(cc={h.cc})"
                hotspot_labels.append(label)
                if resolved_target.exists():
                    hid = f"hotspot:{h.file_path}:{h.function_name}"
                    graph.add_node(
                        SurfaceNode(
                            node_id=hid,
                            kind="hotspot",
                            label=label,
                            priority=round(min(10.0, h.cc / 10.0), 2),
                            metadata={"line": h.line_number, "cc": h.cc},
                        )
                    )
                    graph.add_edge(SurfaceEdge(src="svc:app", dst=hid, relation="exposes"))

        # 2. Blue Team Detection-as-Code validation stage against external telemetry corpus
        blue = BlueTeamAgent(
            mission_id=roe.mission_id,
            blackboard=bb,
            policy=policy,
            oracle_secret=oracle_secret,
        )
        corpus_path = telemetry_corpus_path or (default_configs / "telemetry_corpus.yaml")
        if not corpus_path.is_file():
            if telemetry_corpus_path is not None:
                raise FileNotFoundError(f"Telemetry corpus not found: {telemetry_corpus_path}")
            corpus_path = Path(__file__).resolve().parents[3] / "configs" / "telemetry_corpus.yaml"
        detection_passed = 0
        seen_cwes: set[str] = set()
        if corpus_path.is_file():
            for cand in candidates:
                if cand.cwe in seen_cwes:
                    continue
                seen_cwes.add(cand.cwe)
                rule = _blue_team_rule_for_cwe(cand.cwe)
                corpus = load_telemetry_corpus(corpus_path, cand.cwe)
                det_res = blue.validate_detection_rule(rule=rule, corpus=corpus, finding_id=cand.finding_id)
                if det_res.passed:
                    detection_passed += 1

        # 3. Per-role multi-model LLM triage, real advisory review, and executive brief
        llm_calls = 0
        llm_cost = 0.0
        models_used: dict[str, str] = {}
        reviewer_verdicts: dict[str, tuple[bool, list[str]]] = {}
        if models_path is not None and not dry_run and candidates:
            models_cfg = load_models_config(models_path)
            router = ModelRouter(
                models_cfg,
                mission_id=roe.mission_id,
                redactor=redactor,
                vault=vault,
                blackboard=bb,
            )
            reviewer = AdvisoryReviewerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
            sec_profile = _resolve_role_profile("security_engineer", agent_specs, models_cfg, llm_profile)
            rev_profile = _resolve_role_profile("reviewer_engineer", agent_specs, models_cfg, llm_profile)
            mgr_profile = _resolve_role_profile("manager", agent_specs, models_cfg, llm_profile)

            for cand in candidates:
                if llm_cost >= roe.budgets.max_cost_usd_mission and roe.budgets.max_cost_usd_mission > 0:
                    break
                snippet = _read_code_snippet(resolved_target, cand.file_path, cand.line_number)
                code_block = f"\nCode context:\n```python\n{snippet}\n```" if snippet else ""

                sec_res = router.complete_sync(
                    profile_name=sec_profile,
                    system_prompt="You are Jamie's Security Engineer. Provide a concise remediation recommendation.",
                    user_prompt=(
                        f"Finding {cand.finding_id} ({cand.cwe}) at {cand.file_path}:{cand.line_number}: "
                        f"{cand.title}. {cand.summary}{code_block}"
                    ),
                    actor="security_engineer",
                    finding_id=cand.finding_id,
                )
                llm_calls += 1
                llm_cost += sec_res.cost_usd
                models_used["security_engineer"] = sec_res.model
                bb.append_event(
                    mission_id=roe.mission_id,
                    actor="security_engineer",
                    event_type=EventType.REMEDIATION_SPEC_CREATED,
                    payload={
                        "finding_id": cand.finding_id,
                        "model": sec_res.model,
                        "recommendation": sec_res.content[:2000],
                    },
                    finding_id=cand.finding_id,
                )

                rev_res = router.complete_sync(
                    profile_name=rev_profile,
                    system_prompt=(
                        'You are Jamie\'s independent Advisory Reviewer. Respond ONLY with JSON: '
                        '{"concurs": true|false, "comments": ["..."]}.'
                    ),
                    user_prompt=(
                        f"Review remediation for {cand.finding_id} ({cand.cwe}) at {cand.file_path}:{cand.line_number}.\n"
                        f"Proposed fix: {sec_res.content[:1000]}{code_block}"
                    ),
                    actor="reviewer_engineer",
                    finding_id=cand.finding_id,
                )
                llm_calls += 1
                llm_cost += rev_res.cost_usd
                models_used["reviewer_engineer"] = rev_res.model
                concurs, comments = _parse_reviewer_response(rev_res.content)
                reviewer_verdicts[cand.finding_id] = (concurs, comments)
                reviewer.submit_review(finding_id=cand.finding_id, concurs=concurs, comments=comments)

            if llm_cost < roe.budgets.max_cost_usd_mission or roe.budgets.max_cost_usd_mission == 0:
                mgr_res = router.complete_sync(
                    profile_name=mgr_profile,
                    system_prompt="You are Jamie's Advisory Manager. Summarize the mission status in 2 sentences.",
                    user_prompt=f"Mission {roe.mission_id}: {len(candidates)} candidate(s), {iac_count} IaC finding(s).",
                    actor="manager",
                )
                llm_calls += 1
                llm_cost += mgr_res.cost_usd
                models_used["manager"] = mgr_res.model

        # 4. Raise human checkpoints for discovered candidates; pause or complete cleanly
        pending_cp_ids: list[str] = []
        if candidates and not dry_run:
            for cand in candidates:
                cp_meta: dict[str, object] = {}
                review_suffix = ""
                if cand.finding_id in reviewer_verdicts:
                    r_concurs, r_comments = reviewer_verdicts[cand.finding_id]
                    cp_meta["reviewer_concurs"] = r_concurs
                    cp_meta["reviewer_comments"] = r_comments
                    verdict_label = "CONCURS" if r_concurs else "DOES NOT CONCUR"
                    review_suffix = f" | Reviewer: {verdict_label} ({r_comments[0][:120]})"
                cp = cp_mgr.raise_checkpoint(
                    checkpoint_type=CheckpointId.CP_4,
                    summary=f"Review finding {cand.finding_id} ({cand.cwe}): {cand.title}{review_suffix}",
                    finding_id=cand.finding_id,
                    timeout_s=roe.autonomy.checkpoint_timeout_s,
                    actor="orchestrator",
                    metadata=cp_meta,
                )
                pending_cp_ids.append(cp.checkpoint_id)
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
            complexity_hotspots=hotspot_labels,
            detection_rules_passed=detection_passed,
            llm_calls=llm_calls,
            llm_cost_usd=round(llm_cost, 6),
            models_used_by_role=models_used,
            pending_checkpoints=pending_cp_ids,
            audit_chain_events=verified_events,
        )
    finally:
        bb.close()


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
    from jamie.core.worktree import PathGuardViolationError, normalize_posix_path, validate_patch_candidate_paths

    if not cand_file:
        return False, "No candidate file path available for LLM patching"
    target_path = (repo_root / cand_file).resolve()
    repo_resolved = repo_root.resolve()
    if not target_path.is_relative_to(repo_resolved) or not target_path.is_file():
        return False, f"Candidate file {cand_file!r} is missing or outside target repo"

    raw_src = target_path.read_text(encoding="utf-8", errors="replace")
    redacted_src = redactor.redact_for_cloud(raw_src)
    system_prompt = (
        "You are Jamie's SWE Remediation Agent. Return ONLY a strict JSON object with keys "
        '"file_path" (relative POSIX path matching the target file) and "replacement_content" '
        "(complete updated file content fixing the vulnerability). Do not modify test files, CI files, or configs."
    )
    user_prompt = (
        f"Fix {cand_cwe} ({cand_title}) near line {cand_line} in `{cand_file}`.\n\n"
        f"Current file content (redacted):\n```python\n{redacted_src[:6000]}\n```"
    )
    try:
        resp = router.complete_sync(
            profile_name=profile,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            actor="agent.swe",
        )
    except Exception as exc:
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

    # Fail-closed SWE path guard BEFORE touching disk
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


def _finding_still_present_in_repo(
    repo_root: Path,
    *,
    file_path: str,
    cwe: str,
    sink_symbol: str,
    function_name: str = "",
) -> bool:
    """Re-run real deterministic AST SAST and route discovery to check if a finding still exists."""
    from jamie.agents.ast_routes import discover_python_routes
    from jamie.agents.ast_sast import scan_python_ast_sast

    if cwe == "CWE-862":
        for route in discover_python_routes(repo_root):
            if route.file_path == file_path and route.function_name == sink_symbol and not route.has_auth_decorator:
                return True
        return False

    for sf in scan_python_ast_sast(repo_root):
        if sf.file_path != file_path or sf.cwe != cwe:
            continue
        if sink_symbol and sf.sink_symbol != sink_symbol:
            continue
        if function_name and sf.function_name and sf.function_name != function_name:
            continue
        return True
    return False


def _compute_verifier_provenance(rendered_cmd: list[str], cwd: Path) -> tuple[str, str | None]:
    """Return (cmd_sha256, script_sha256) binding the exact verifier invocation and script file into audit events."""
    import hashlib

    cmd_sha = hashlib.sha256(json.dumps(rendered_cmd, separators=(",", ":")).encode("utf-8")).hexdigest()
    script_sha: str | None = None
    # Prefer script arguments (argv[1:]) over argv[0] interpreter binaries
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
    """Resume a paused mission after signed CP-4 approvals using ONLY real evidence (zero stub oracles).

    Fail-closed rules:
    - Verification requires a real `verify_cmd` (which must exit 0 AND emit the per-finding challenge-response token
      `JAMIE_VERIFIED:<JAMIE_FINDING_ID>:<JAMIE_VERIFY_NONCE>`) or `verification_probe` callable; otherwise findings
      move to `NEEDS_HUMAN` / `REJECTED`.
    - Patching requires an actual non-empty substantive git diff in `target_repo` touching the finding's file (or
      optional `--models` LLM worktree patcher strictly gated by `validate_patch_candidate_paths` BEFORE writing).
    - Replay re-scans `target_repo` scoped by enclosing function (and runs `test_cmd` if given) to prove remediation.
    - Tier 3 Active Defense runs `simulate_dry_run` unless a real `defense_executor` callable is supplied.
    """
    import secrets as _secrets_mod
    import subprocess

    from jamie.agents.phase1 import SweAgent
    from jamie.checkpoints.manager import CheckpointError
    from jamie.core.artifacts import ArtifactStore
    from jamie.core.blackboard import derive_oracle_secret
    from jamie.core.schemas import CheckpointAction, FindingState
    from jamie.core.worktree import git_changed_files
    from jamie.defense.active import ActiveDefenseController, SignedPlaybook, TelemetrySignal
    from jamie.oracles.predicates import PredicateVerdict
    from jamie.oracles.runner import ReplayOracle, TestOracle, VerificationOracle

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

        pending_cp4 = [
            cp for cp in cp_mgr.list_checkpoints(pending_only=True) if cp.checkpoint_type == CheckpointId.CP_4
        ]
        if pending_cp4:
            raise CheckpointError(
                f"Mission {roe.mission_id!r} still has {len(pending_cp4)} pending CP-4 checkpoint(s); "
                "resolve them before resuming"
            )

        orch = DeterministicOrchestrator.resume_from_blackboard(bb, roe.mission_id)
        if orch.mission.state == MissionState.PAUSED_ON_CHECKPOINT:
            orch.transition_mission(MissionState.RUNNING, reason="cp4_checkpoints_resolved")

        # Map finding_id -> creation metadata from CANDIDATE_CREATED events
        finding_meta: dict[str, dict[str, object]] = {}
        for ev in bb.list_events(mission_id=roe.mission_id):
            if ev.event_type == EventType.CANDIDATE_CREATED and ev.finding_id:
                finding_meta[ev.finding_id] = dict(ev.payload)

        ver_oracle = VerificationOracle(
            mission_id=roe.mission_id,
            blackboard=bb,
            artifacts=artifacts,
            redactor=redactor,
            oracle_secret=oracle_secret,
        )
        test_oracle = TestOracle(artifacts=artifacts, redactor=redactor)
        replay_oracle = ReplayOracle()
        swe = SweAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
        qe = QualityEngineerAgent(
            mission_id=roe.mission_id,
            blackboard=bb,
            policy=policy,
            oracle_secret=oracle_secret,
        )

        processed = verified = patched = replay_blocked = closed = aborted = awaiting_evidence = 0
        llm_patches_attempted = llm_patches_blocked = 0
        py_files = sorted(resolved_target.rglob("*.py")) if resolved_target.exists() else []

        models_router: ModelRouter | None = None
        selected_patch_profile = llm_profile
        if models_path is not None:
            models_cfg = load_models_config(models_path)
            models_router = ModelRouter(
                models_cfg,
                mission_id=roe.mission_id,
                redactor=redactor,
                vault=vault,
                blackboard=bb,
            )
            if selected_patch_profile not in models_cfg.profiles:
                selected_patch_profile = next(iter(models_cfg.profiles.keys()))

        try:
            real_changed_files = set(git_changed_files(resolved_target)) if resolved_target.exists() else set()
        except (subprocess.CalledProcessError, FileNotFoundError, OSError):
            real_changed_files = set()

        resolved_cp4 = [
            cp
            for cp in cp_mgr.list_checkpoints(pending_only=False)
            if cp.checkpoint_type == CheckpointId.CP_4 and cp.status == "RESOLVED" and cp.finding_id
        ]
        for cp in resolved_cp4:
            fid = str(cp.finding_id)
            proj = orch.mission.findings.get(fid)
            if proj is None or proj.state != FindingState.CANDIDATE:
                continue
            processed += 1

            if cp.action in (CheckpointAction.ABORT, CheckpointAction.ACCEPT_RISK):
                orch.transition_finding(fid, FindingState.REJECTED, guard="cp4_rejected", reason=cp.note or "")
                aborted += 1
                continue

            if cp.action != CheckpointAction.APPROVE:
                continue

            meta = finding_meta.get(fid, {})
            cand_file = str(meta.get("file_path") or "")
            cand_cwe = str(meta.get("cwe") or "CWE-000")
            cand_sink = str(meta.get("sink_symbol") or "")
            cand_func = str(meta.get("function_name") or "")
            cand_title = str(meta.get("title") or fid)
            cand_line = int(meta.get("line_number") or meta.get("line_start") or 1)
            verify_nonce = _secrets_mod.token_hex(16)
            finding_env = {
                "JAMIE_FINDING_ID": fid,
                "JAMIE_FINDING_CWE": cand_cwe,
                "JAMIE_FINDING_FILE": cand_file,
                "JAMIE_FINDING_LINE": str(cand_line),
                "JAMIE_FINDING_SINK": cand_sink,
                "JAMIE_FINDING_FUNCTION": cand_func,
                "JAMIE_VERIFY_NONCE": verify_nonce,
            }

            if roe.autonomy.tier == 1:
                orch.transition_finding(fid, FindingState.UNVERIFIED_PROPOSAL, guard="tier1_proposal")
                orch.transition_finding(fid, FindingState.AWAITING_APPROVAL, guard="proposal_ready")
                awaiting_evidence += 1
                continue

            # 1. Real Verification Oracle stage (fail closed if no verifier supplied)
            orch.transition_finding(fid, FindingState.HYPOTHESIS, guard="cp4_approved")
            if verification_probe is None and not verify_cmd:
                orch.transition_finding(
                    fid,
                    FindingState.NEEDS_HUMAN,
                    guard="no_verifier_configured",
                    reason="No --verify-cmd or verification_probe supplied; refusing to fabricate verification",
                )
                awaiting_evidence += 1
                continue

            if callable(verification_probe):
                verdict = verification_probe(fid, meta)
                raw_ev = f"verification_probe:{fid}:{verdict.detail}"
            else:
                assert verify_cmd is not None
                if len(verify_cmd) == 1 and Path(verify_cmd[0]).name.lower() in ("true", "true.exe", ":"):
                    raise ValueError(
                        f"Refusing vacuous no-op --verify-cmd {verify_cmd!r}; supply a real per-finding verifier "
                        "script reading JAMIE_FINDING_* & JAMIE_VERIFY_NONCE and emitting "
                        "JAMIE_VERIFIED:<JAMIE_FINDING_ID>:<JAMIE_VERIFY_NONCE>"
                    )
                placeholders = {
                    "{finding_id}": fid,
                    "{cwe}": cand_cwe,
                    "{file}": cand_file,
                    "{line}": str(cand_line),
                    "{sink}": cand_sink,
                    "{function}": cand_func,
                    "{verify_nonce}": verify_nonce,
                }
                rendered_cmd: list[str] = []
                for tok in verify_cmd:
                    out_tok = tok
                    for ph, val in placeholders.items():
                        out_tok = out_tok.replace(ph, val)
                    rendered_cmd.append(out_tok)
                cmd_sha256, script_sha256 = _compute_verifier_provenance(rendered_cmd, resolved_target)
                cmd_res = test_oracle.run_command(rendered_cmd, cwd=resolved_target, env=finding_env)
                expected_attestation = f"JAMIE_VERIFIED:{fid}:{verify_nonce}"
                attested = any(
                    line.strip() == expected_attestation for line in cmd_res.stdout_text.splitlines()
                )
                verified_ok = bool(cmd_res.passed and attested)
                if cmd_res.passed and not attested:
                    detail_msg = (
                        f"Command {rendered_cmd!r} exited 0 for {fid} but did NOT emit required "
                        f"per-finding challenge-response token JAMIE_VERIFIED:<finding_id>:<nonce> (fail-closed)"
                    )
                else:
                    detail_msg = (
                        f"Command {rendered_cmd!r} exited with code {cmd_res.returncode} "
                        f"for finding {fid} (nonce_attested={attested})"
                    )
                verdict = PredicateVerdict(
                    verified=verified_ok,
                    predicate_type="command_verifier",
                    detail=detail_msg,
                    verifier_cmd_sha256=cmd_sha256,
                    verifier_script_sha256=script_sha256,
                    nonce_attested=attested,
                )
                raw_ev = (
                    f"verify_cmd:{fid}:cmd_sha256={cmd_sha256}:script_sha256={script_sha256}:"
                    f"rc={cmd_res.returncode}:nonce_attested={attested}:stdout={cmd_res.stdout_ref}"
                )

            ver_oracle.record_verdict(
                finding_id=fid,
                verdict=verdict,
                raw_evidence=raw_ev,
            )
            orch = DeterministicOrchestrator.resume_from_blackboard(bb, roe.mission_id)
            if not verdict.verified:
                orch.transition_finding(fid, FindingState.REJECTED, guard="verification_failed")
                aborted += 1
                continue
            orch.transition_finding(fid, FindingState.VERIFIED, guard="oracle_verification_passed")
            verified += 1

            # 2. Real Patch Candidate stage (requires actual git diff touching cand_file;
            #    optional --models LLM worktree patcher is strictly gated by path guards BEFORE writing)
            orch.transition_finding(fid, FindingState.REMEDIATING, guard="remediation_started")
            if cand_file and cand_file not in real_changed_files and models_router is not None:
                llm_patches_attempted += 1
                ok, patch_msg = _propose_and_apply_llm_patch(
                    router=models_router,
                    profile=selected_patch_profile,
                    redactor=redactor,
                    repo_root=resolved_target,
                    cand_file=cand_file,
                    cand_cwe=cand_cwe,
                    cand_line=cand_line,
                    cand_title=cand_title,
                )
                if ok:
                    try:
                        real_changed_files = set(git_changed_files(resolved_target))
                    except (subprocess.CalledProcessError, FileNotFoundError, OSError):
                        real_changed_files = set()
                else:
                    llm_patches_blocked += 1
                    bb.append_event(
                        mission_id=roe.mission_id,
                        actor="policy_engine",
                        event_type=EventType.POLICY_VIOLATION_BLOCKED,
                        finding_id=fid,
                        payload={"reason": patch_msg, "file_path": cand_file},
                    )
                    orch = DeterministicOrchestrator.resume_from_blackboard(bb, roe.mission_id)

            from jamie.core.worktree import git_file_has_substantive_diff

            if (
                not cand_file
                or cand_file not in real_changed_files
                or not git_file_has_substantive_diff(resolved_target, cand_file)
            ):
                awaiting_evidence += 1
                continue

            swe.record_patch_candidate(
                finding_id=fid,
                diff_summary=f"Recorded substantive patch candidate diff touching {cand_file} for {cand_cwe} ({fid})",
                worktree_path=resolved_target,
            )
            if py_files:
                qe.run_quality_gates(files=py_files, finding_id=fid)
            orch = DeterministicOrchestrator.resume_from_blackboard(bb, roe.mission_id)
            orch.transition_finding(fid, FindingState.PATCH_CANDIDATE, guard="patch_candidate_created")
            patched += 1

            # 3. Real Replay Oracle stage (re-scans patched code + optional test_cmd)
            still_vuln = _finding_still_present_in_repo(
                resolved_target,
                file_path=cand_file,
                cwe=cand_cwe,
                sink_symbol=cand_sink,
                function_name=cand_func,
            )
            tests_ok = True
            if test_cmd:
                tests_ok = test_oracle.run_command(test_cmd, cwd=resolved_target, env=finding_env).passed

            replay_res = replay_oracle.verify_fix(
                base_input=f"{cand_cwe}:{cand_file}:{cand_line}",
                probe_fn=lambda variant, _vuln=still_vuln, _tok=tests_ok: PredicateVerdict(
                    verified=(_vuln or not _tok),
                    predicate_type="rescan_and_test_replay",
                    detail=(
                        f"Finding still present or tests failed for {variant[:60]}"
                        if (_vuln or not _tok)
                        else f"Finding absent in patched code and tests passed for {variant[:60]}"
                    ),
                ),
                blackboard=bb,
                mission_id=roe.mission_id,
                finding_id=fid,
                oracle_secret=oracle_secret,
            )
            orch = DeterministicOrchestrator.resume_from_blackboard(bb, roe.mission_id)
            if replay_res.patch_holds:
                orch.transition_finding(fid, FindingState.REPLAY_BLOCKED, guard="oracle_replay_passed")
                replay_blocked += 1
                orch.transition_finding(fid, FindingState.AWAITING_APPROVAL, guard="replay_verified")
                orch.transition_finding(fid, FindingState.CLOSED, guard="cp4_approved")
                closed += 1
            else:
                awaiting_evidence += 1

        # 4. Tier 3 Active Defense stage: dry-run only unless a real defense_executor is provided
        defense_applied = 0
        defense_dry_runs = 0
        if roe.autonomy.tier >= 3 and hmac_key:
            controller = ActiveDefenseController(
                mission_id=roe.mission_id,
                autonomy_tier=roe.autonomy.tier,
                blackboard=bb,
                checkpoint_manager=cp_mgr,
                playbook_secret=hmac_key,
            )
            for cp5 in cp_mgr.list_checkpoints(pending_only=False):
                if (
                    cp5.checkpoint_type == CheckpointId.CP_5
                    and cp5.status == "RESOLVED"
                    and cp5.action == CheckpointAction.APPROVE
                    and isinstance(cp5.metadata.get("playbook"), dict)
                    and isinstance(cp5.metadata.get("signals"), list)
                ):
                    pb = SignedPlaybook.model_validate(cp5.metadata["playbook"])
                    sigs = [TelemetrySignal.model_validate(s) for s in cp5.metadata["signals"]]
                    if callable(defense_executor):
                        controller.execute(
                            playbook=pb,
                            signals=sigs,
                            cp5_checkpoint_id=cp5.checkpoint_id,
                            apply_fn=defense_executor,
                        )
                        defense_applied += 1
                    else:
                        controller.simulate_dry_run(playbook=pb, signals=sigs)
                        defense_dry_runs += 1

        final_mission_state = (
            MissionState.PAUSED_ON_CHECKPOINT if awaiting_evidence > 0 else MissionState.COMPLETED
        )
        orch.transition_mission(
            final_mission_state,
            reason="awaiting_real_verification_or_patch" if awaiting_evidence > 0 else "closed_loop_resume_completed",
        )
        AdvisoryManagerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy).summarize_mission()
        verified_events = bb.verify_chain(oracle_secret=oracle_secret)

        return MissionResumeSummary(
            mission_id=roe.mission_id,
            status=final_mission_state.value,
            findings_processed=processed,
            findings_verified=verified,
            findings_patched=patched,
            findings_replay_blocked=replay_blocked,
            findings_closed=closed,
            findings_aborted=aborted,
            findings_awaiting_evidence=awaiting_evidence,
            llm_patches_attempted=llm_patches_attempted,
            llm_patches_blocked=llm_patches_blocked,
            active_defense_applied=defense_applied,
            active_defense_dry_runs=defense_dry_runs,
            audit_chain_events=verified_events,
        )
    finally:
        bb.close()


def run_demo(*, output_dir: Path, target_repo: Path | None = None) -> dict[str, object]:
    """Run a zero-config deterministic demo mission (zero API keys, zero Docker) and write report.md + report.sarif."""
    import secrets as _secrets
    from datetime import UTC, datetime, timedelta

    import yaml

    from jamie.policy.roe import sign_roe_hmac
    from jamie.reporting.exporter import export_report

    output_dir.mkdir(parents=True, exist_ok=True)
    repo_root = Path(__file__).resolve().parents[3]

    demo_target = target_repo
    if demo_target is None:
        bundled_lab = repo_root / "lab" / "app"
        if bundled_lab.is_dir():
            demo_target = bundled_lab
        else:
            demo_target = output_dir / "demo_target"
            demo_target.mkdir(parents=True, exist_ok=True)
            (demo_target / "app.py").write_text(
                "\n".join(
                    [
                        "def get_record(cur, rec_id):",
                        "    return cur.execute(f'SELECT * FROM records WHERE id = {rec_id}')",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

    demo_secret = _secrets.token_hex(16)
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
    assert isinstance(auth_dict, dict)
    sig_dict = auth_dict["signature"]
    assert isinstance(sig_dict, dict)
    sig_dict["value"] = sign_roe_hmac(roe_dict, demo_secret)

    roe_path = output_dir / "roe.demo.yaml"
    roe_path.write_text(yaml.safe_dump(roe_dict, sort_keys=False), encoding="utf-8")
    db_path = output_dir / "jamie_demo.db"
    if db_path.exists():
        db_path.unlink()

    summary = run_mission(
        roe_path=roe_path,
        db_path=db_path,
        target_repo=demo_target,
        dry_run=False,
        hmac_key=demo_secret,
    )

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


_SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_CWE_DEFAULT_SEVERITY: dict[str, str] = {
    "CWE-78": "high",
    "CWE-89": "high",
    "CWE-94": "high",
    "CWE-502": "high",
    "CWE-22": "high",
    "CWE-639": "medium",
    "CWE-862": "medium",
    "CWE-918": "medium",
}


def run_scan(
    target_repo: Path,
    *,
    sast_backend: str = "builtin",
    fail_on: str = "high",
) -> dict[str, object]:
    """Zero-config DevSecOps scan (no roe.yaml, no --db, no API keys) with SARIF 2.1.0 & severity gate."""
    import tempfile
    from datetime import UTC, datetime, timedelta

    from jamie.policy.roe import RoEConfig
    from jamie.reporting.exporter import export_report

    resolved = target_repo.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target_repo}")
    if fail_on not in ("none", "low", "medium", "high", "critical"):
        raise ValueError(f"Unsupported fail_on threshold: {fail_on!r}")

    now = datetime.now(UTC)
    mission_id = "jamie-scan"
    roe = RoEConfig.model_validate(
        {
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
        }
    )

    with tempfile.TemporaryDirectory(prefix="jamie-scan-") as tmp:
        bb = Blackboard(Path(tmp) / "scan.sqlite")
        try:
            policy = PolicyEngine(roe, blackboard=bb)
            orch = DeterministicOrchestrator(bb, mission_id=mission_id, tier=1)
            orch.initialize_mission(payload={"dry_run": True, "target_repo": str(resolved)})
            orch.transition_mission(MissionState.PREFLIGHT, reason="scan_init")
            orch.transition_mission(MissionState.RUNNING, reason="scan_started")

            sec = SecurityEngineerAgent(mission_id=mission_id, blackboard=bb, policy=policy)
            cands = sec.scan_repository(resolved, sast_backend=sast_backend)

            sse = SecuritySystemsEngineerAgent(mission_id=mission_id, blackboard=bb, policy=policy)
            iac_res = sse.evaluate_iac(resolved)
            iac_items = [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity.lower(),
                    "file_path": f.file_path,
                    "message": f.message,
                }
                for f in iac_res.findings
            ]

            finding_items: list[dict[str, object]] = []
            for c in cands:
                sev = (c.severity or _CWE_DEFAULT_SEVERITY.get(c.cwe or "", "medium")).lower()
                finding_items.append(
                    {
                        "finding_id": c.finding_id,
                        "cwe": c.cwe or "JAMIE-FINDING",
                        "severity": sev,
                        "title": c.title,
                        "file_path": c.file_path,
                        "line_start": c.line_number,
                    }
                )

            by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for item in finding_items:
                s = str(item["severity"]).lower()
                if s in by_sev:
                    by_sev[s] += 1
            for iac in iac_items:
                s = str(iac["severity"]).lower()
                if s in by_sev:
                    by_sev[s] += 1

            threshold = _SEVERITY_RANK.get(fail_on, 999)
            violating = sum(
                count for sev_name, count in by_sev.items() if _SEVERITY_RANK[sev_name] >= threshold
            )
            gate_passed = fail_on == "none" or violating == 0

            sarif_text = export_report(bb, mission_id=mission_id, fmt="sarif")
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
                "sarif": sarif_text,
            }
        finally:
            bb.close()

