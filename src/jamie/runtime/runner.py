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

    default_configs = configs_dir or (Path(__file__).resolve().parents[3] / "configs")
    agent_specs: dict[str, AgentSpec] = (
        load_agent_specs(default_configs, enabled_optional=roe.autonomy.optional_agents)
        if (default_configs / "core").is_dir()
        else {}
    )

    import secrets as _secrets

    from jamie.core.blackboard import derive_oracle_secret

    oracle_secret: bytes | None = None
    if not dry_run:
        oracle_secret = (
            derive_oracle_secret(hmac_key, roe.mission_id)
            if hmac_key
            else _secrets.token_bytes(32)
        )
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
        orch.initialize_mission(
            payload={
                "dry_run": dry_run,
                "target_repo": str(resolved_target),
                "oracle_mac_required": not dry_run,
                "signed_approvals_required": not dry_run,
            }
        )
        orch.transition_mission(MissionState.PREFLIGHT, reason="roe_loaded")
        orch.transition_mission(MissionState.RUNNING, reason="preflight_passed")

        # 1. Deterministic discovery, IaC check, attack-surface graph, and AST quality gate
        sse = SecuritySystemsEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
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
        quality_ok = qe.run_quality_gates(files=py_files).passed if py_files else True

        # 2. Blue Team Detection-as-Code validation stage against external telemetry corpus
        blue = BlueTeamAgent(
            mission_id=roe.mission_id,
            blackboard=bb,
            policy=policy,
            oracle_secret=oracle_secret,
        )
        corpus_path = default_configs / "telemetry_corpus.yaml"
        if not corpus_path.is_file():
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
            detection_rules_passed=detection_passed,
            llm_calls=llm_calls,
            llm_cost_usd=round(llm_cost, 6),
            models_used_by_role=models_used,
            pending_checkpoints=pending_cp_ids,
            audit_chain_events=verified_events,
        )
    finally:
        bb.close()
