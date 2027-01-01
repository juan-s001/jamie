"""Focused stage helpers extracted from `run_mission` to keep every function below CC 20."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jamie.agents.blue_team import BlueTeamAgent
from jamie.agents.loader import AgentSpec
from jamie.agents.phase1 import AdvisoryReviewerAgent, SecurityEngineerAgent
from jamie.agents.quality_engineer import QualityEngineerAgent
from jamie.agents.red_team import RedTeamAgent
from jamie.agents.systems_engineer import SecuritySystemsEngineerAgent
from jamie.checkpoints.manager import CheckpointManager
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import Candidate, CheckpointId, EventType
from jamie.models.redactor import Redactor, SecretsVault
from jamie.models.router import ModelRouter, ModelsConfig, load_models_config
from jamie.oracles.detection import DetectionRule, load_telemetry_corpus
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import RoEConfig

_CWE_RULE_SPECS: dict[str, dict[str, str]] = {
    "CWE-862": {"auth_state": "missing_auth", "http_status": "200"},
    "CWE-89": {"query_mode": "interpolated"},
    "CWE-78": {"shell_invoked": "true"},
    "CWE-94": {"eval_sink": "dynamic_eval"},
    "CWE-502": {"deserializer": "unsafe_loader"},
    "CWE-22": {"path_contained": "false"},
}


def resolve_role_profile(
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


def parse_reviewer_response(raw_text: str) -> tuple[bool, list[str]]:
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


def read_code_snippet(repo_root: Path, file_path: str, line_number: int, *, radius: int = 8) -> str:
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


def blue_team_rule_for_cwe(cwe: str) -> DetectionRule:
    match_fields = _CWE_RULE_SPECS.get(cwe, {"cwe_category": cwe})
    return DetectionRule(
        rule_id=f"DET-{cwe}",
        title=f"Detect anomalous {cwe} telemetry pattern",
        match_fields=match_fields,
    )


def run_discovery_stage(
    *,
    roe: RoEConfig,
    resolved_target: Path,
    bb: Blackboard,
    policy: PolicyEngine,
    oracle_secret: bytes | None,
) -> tuple[list[Candidate], int, list[str], bool, list[str]]:
    """Run IaC checks, Attack-Surface Graph mapping, SAST discovery, and AST quality gates."""
    sse = SecuritySystemsEngineerAgent(
        mission_id=roe.mission_id, blackboard=bb, policy=policy, oracle_secret=oracle_secret
    )
    iac_res = sse.evaluate_iac(resolved_target) if resolved_target.exists() else None
    iac_count = len(iac_res.findings) if iac_res is not None else 0

    rt = RedTeamAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    graph: Any = None
    prioritized: list[str] = []
    if resolved_target.exists():
        graph = rt.map_repository_surface(resolved_target)
        prioritized = rt.plan_campaign(graph).prioritized_endpoints

    sec = SecurityEngineerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    candidates = sec.scan_repository(resolved_target) if resolved_target.exists() else []

    py_files = sorted(resolved_target.rglob("*.py")) if resolved_target.exists() else []
    qe = QualityEngineerAgent(
        mission_id=roe.mission_id, blackboard=bb, policy=policy, oracle_secret=oracle_secret
    )
    quality_report = qe.run_quality_gates(files=py_files, base_dir=resolved_target) if py_files else None
    quality_ok = quality_report.passed if quality_report is not None else True
    hotspot_labels = _record_hotspots(quality_report, graph)
    return candidates, iac_count, prioritized, quality_ok, hotspot_labels


def _record_hotspots(quality_report: Any, graph: Any) -> list[str]:
    if quality_report is None or not quality_report.hotspots:
        return []
    from jamie.graph.surface import SurfaceEdge, SurfaceNode

    labels: list[str] = []
    for h in quality_report.hotspots[:15]:
        label = f"{h.file_path}:{h.function_name}(cc={h.cc})"
        labels.append(label)
        if graph is not None:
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
    return labels


def run_detection_stage(
    *,
    roe: RoEConfig,
    candidates: list[Candidate],
    bb: Blackboard,
    policy: PolicyEngine,
    oracle_secret: bytes | None,
    default_configs: Path,
    telemetry_corpus_path: Path | None,
) -> int:
    """Validate Blue Team detection rules against the external telemetry corpus."""
    blue = BlueTeamAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy, oracle_secret=oracle_secret)
    corpus_path = telemetry_corpus_path or (default_configs / "telemetry_corpus.yaml")
    if not corpus_path.is_file():
        if telemetry_corpus_path is not None:
            raise FileNotFoundError(f"Telemetry corpus not found: {telemetry_corpus_path}")
        corpus_path = Path(__file__).resolve().parents[4] / "configs" / "telemetry_corpus.yaml"
    if not corpus_path.is_file():
        return 0
    passed = 0
    seen_cwes: set[str] = set()
    for cand in candidates:
        if cand.cwe in seen_cwes:
            continue
        seen_cwes.add(cand.cwe)
        corpus = load_telemetry_corpus(corpus_path, cand.cwe)
        if blue.validate_detection_rule(rule=blue_team_rule_for_cwe(cand.cwe), corpus=corpus, finding_id=cand.finding_id).passed:
            passed += 1
    return passed


def run_llm_triage_stage(
    *,
    roe: RoEConfig,
    resolved_target: Path,
    candidates: list[Candidate],
    iac_count: int,
    models_path: Path,
    llm_profile: str,
    agent_specs: dict[str, AgentSpec],
    bb: Blackboard,
    policy: PolicyEngine,
    redactor: Redactor,
    vault: SecretsVault,
) -> tuple[int, float, dict[str, str], dict[str, tuple[bool, list[str]]]]:
    """Run per-role LLM triage, fail-closed peer review, and advisory manager summary."""
    models_cfg = load_models_config(models_path)
    router = ModelRouter(models_cfg, mission_id=roe.mission_id, redactor=redactor, vault=vault, blackboard=bb)
    reviewer = AdvisoryReviewerAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)
    sec_profile = resolve_role_profile("security_engineer", agent_specs, models_cfg, llm_profile)
    rev_profile = resolve_role_profile("reviewer_engineer", agent_specs, models_cfg, llm_profile)
    mgr_profile = resolve_role_profile("manager", agent_specs, models_cfg, llm_profile)

    llm_calls = 0
    llm_cost = 0.0
    models_used: dict[str, str] = {}
    reviewer_verdicts: dict[str, tuple[bool, list[str]]] = {}
    max_budget = roe.budgets.max_cost_usd_mission

    for cand in candidates:
        if max_budget > 0 and llm_cost >= max_budget:
            break
        snippet = read_code_snippet(resolved_target, cand.file_path, cand.line_number)
        code_block = f"\nCode context:\n```python\n{snippet}\n```" if snippet else ""
        sec_res = router.complete_sync(
            profile_name=sec_profile,
            system_prompt="You are Jamie's Security Engineer. Provide a concise remediation recommendation.",
            user_prompt=f"Finding {cand.finding_id} ({cand.cwe}) at {cand.file_path}:{cand.line_number}: {cand.title}. {cand.summary}{code_block}",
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
            payload={"finding_id": cand.finding_id, "model": sec_res.model, "recommendation": sec_res.content[:2000]},
            finding_id=cand.finding_id,
        )
        rev_res = router.complete_sync(
            profile_name=rev_profile,
            system_prompt='You are Jamie\'s independent Advisory Reviewer. Respond ONLY with JSON: {"concurs": true|false, "comments": ["..."]}.',
            user_prompt=f"Review remediation for {cand.finding_id} ({cand.cwe}) at {cand.file_path}:{cand.line_number}.\nProposed fix: {sec_res.content[:1000]}{code_block}",
            actor="reviewer_engineer",
            finding_id=cand.finding_id,
        )
        llm_calls += 1
        llm_cost += rev_res.cost_usd
        models_used["reviewer_engineer"] = rev_res.model
        concurs, comments = parse_reviewer_response(rev_res.content)
        reviewer_verdicts[cand.finding_id] = (concurs, comments)
        reviewer.submit_review(finding_id=cand.finding_id, concurs=concurs, comments=comments)

    if max_budget == 0 or llm_cost < max_budget:
        mgr_res = router.complete_sync(
            profile_name=mgr_profile,
            system_prompt="You are Jamie's Advisory Manager. Summarize the mission status in 2 sentences.",
            user_prompt=f"Mission {roe.mission_id}: {len(candidates)} candidate(s), {iac_count} IaC finding(s).",
            actor="manager",
        )
        llm_calls += 1
        llm_cost += mgr_res.cost_usd
        models_used["manager"] = mgr_res.model

    return llm_calls, llm_cost, models_used, reviewer_verdicts


def raise_review_checkpoints(
    *,
    roe: RoEConfig,
    candidates: list[Candidate],
    cp_mgr: CheckpointManager,
    reviewer_verdicts: dict[str, tuple[bool, list[str]]],
) -> list[str]:
    """Raise CP-4 human review checkpoints carrying reviewer verdict metadata."""
    pending_cp_ids: list[str] = []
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
    return pending_cp_ids
