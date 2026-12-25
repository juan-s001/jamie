"""Runnable end-to-end mission runner wiring deterministic analysis, ModelRouter, and human checkpoints."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.phase1 import AdvisoryManagerAgent, AdvisoryReviewerAgent, SecurityEngineerAgent
from jamie.agents.quality_engineer import QualityEngineerAgent
from jamie.agents.red_team import RedTeamAgent
from jamie.agents.systems_engineer import SecuritySystemsEngineerAgent
from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import CheckpointId, EventType, MissionState, StrictModel
from jamie.core.state_machine import DeterministicOrchestrator
from jamie.models.redactor import Redactor, SecretsVault
from jamie.models.router import ModelRouter, load_models_config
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
    llm_calls: int
    llm_cost_usd: float
    pending_checkpoints: list[str]
    audit_chain_events: int


def run_mission(
    *,
    roe_path: Path,
    db_path: Path,
    target_repo: Path | None = None,
    models_path: Path | None = None,
    llm_profile: str = "fast_structured",
    dry_run: bool = False,
    hmac_key: str | None = None,
) -> MissionRunSummary:
    """Execute a Jamie mission against `target_repo` with fail-closed RoE verification."""
    roe = load_roe(roe_path)
    resolved_target = target_repo
    if resolved_target is None:
        if roe.scope.repos:
            resolved_target = Path(roe.scope.repos[0])
        else:
            resolved_target = Path(".")

    if not dry_run:
        # Fail closed: require valid signature AND active UTC window on every live run
        verify_roe_authorization(roe, hmac_key=hmac_key)
        base_dirs = [roe_path.resolve().parent, roe_path.resolve().parent.parent]
        if not repo_in_scope(resolved_target, roe, base_dirs=base_dirs):
            raise RoEValidationError(
                f"Target repository {resolved_target} is outside authorized roe.scope.repos ({roe.scope.repos})"
            )

    bb = Blackboard(db_path)
    try:
        vault = SecretsVault(mission_id=roe.mission_id, blackboard=bb)
        redactor = Redactor.from_context(vault=vault, scope_urls=roe.scope.urls)
        policy = PolicyEngine(roe, blackboard=bb, hmac_key=hmac_key)
        cp_mgr = CheckpointManager(bb, mission_id=roe.mission_id)

        orch = DeterministicOrchestrator(
            bb,
            mission_id=roe.mission_id,
            tier=roe.autonomy.tier,
            max_retries_per_finding=roe.budgets.max_retries_per_finding,
        )
        orch.initialize_mission(payload={"dry_run": dry_run, "target_repo": str(resolved_target)})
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
        candidates = sec.scan_unauthenticated_routes(resolved_target) if resolved_target.exists() else []

        py_files = sorted(resolved_target.rglob("*.py")) if resolved_target.exists() else []
        qe = QualityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
        quality_ok = qe.run_quality_gates(files=py_files).passed if py_files else True

        # 2. Optional LLM-assisted remediation spec + advisory review via ModelRouter (strictly redacted & budgeted)
        llm_calls = 0
        llm_cost = 0.0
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
            for cand in candidates:
                if llm_cost >= roe.budgets.max_cost_usd_mission and roe.budgets.max_cost_usd_mission > 0:
                    break
                res = router.complete_sync(
                    profile_name=llm_profile,
                    system_prompt="You are Jamie's Security Engineer. Provide a concise remediation recommendation.",
                    user_prompt=(
                        f"Finding {cand.finding_id} ({cand.cwe}) at {cand.file_path}:{cand.line_number}: "
                        f"{cand.title}. {cand.summary}"
                    ),
                    actor="security_engineer",
                    finding_id=cand.finding_id,
                )
                llm_calls += 1
                llm_cost += res.cost_usd
                bb.append_event(
                    mission_id=roe.mission_id,
                    actor="security_engineer",
                    event_type=EventType.REMEDIATION_SPEC_CREATED,
                    payload={
                        "finding_id": cand.finding_id,
                        "model": res.model,
                        "recommendation": res.content[:2000],
                    },
                    finding_id=cand.finding_id,
                )
                reviewer.submit_review(
                    finding_id=cand.finding_id,
                    concurs=True,
                    comments=[f"LLM-assisted spec drafted via {res.model} (advisory only)"],
                )

        # 3. Raise human checkpoints for discovered candidates; pause or complete cleanly
        pending_cp_ids: list[str] = []
        if candidates and not dry_run:
            for cand in candidates:
                cp = cp_mgr.raise_checkpoint(
                    checkpoint_type=CheckpointId.CP_4,
                    summary=f"Review finding {cand.finding_id} ({cand.cwe}): {cand.title}",
                    finding_id=cand.finding_id,
                    timeout_s=roe.autonomy.checkpoint_timeout_s,
                    actor="orchestrator",
                )
                pending_cp_ids.append(cp.checkpoint_id)
            orch = DeterministicOrchestrator.resume_from_blackboard(bb, roe.mission_id)
            orch.transition_mission(MissionState.PAUSED_ON_CHECKPOINT, reason="awaiting_human_review")
            final_status = MissionState.PAUSED_ON_CHECKPOINT.value
        else:
            orch = DeterministicOrchestrator.resume_from_blackboard(bb, roe.mission_id)
            orch.transition_mission(MissionState.COMPLETED, reason="dry_run_or_no_candidates")
            final_status = MissionState.COMPLETED.value

        # Advisory manager executive check (read-only)
        AdvisoryManagerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy).summarize_mission()
        verified_events = bb.verify_chain()

        return MissionRunSummary(
            mission_id=roe.mission_id,
            status=final_status,
            dry_run=dry_run,
            target_repo=str(resolved_target),
            candidates_found=len(candidates),
            iac_findings=iac_count,
            prioritized_endpoints=prioritized,
            quality_passed=quality_ok,
            llm_calls=llm_calls,
            llm_cost_usd=round(llm_cost, 6),
            pending_checkpoints=pending_cp_ids,
            audit_chain_events=verified_events,
        )
    finally:
        bb.close()
