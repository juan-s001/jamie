"""Proactive white-box hunt & incremental watch runner combining all 5 pillars."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jamie.core.schemas import StrictModel
from jamie.graph.context_graph import build_security_context_graph
from jamie.models.redactor import Redactor
from jamie.models.router import ModelRouter, load_models_config
from jamie.proactive.arena import ArenaVerdict, run_red_vs_skeptic_arena
from jamie.proactive.chains import (
    ChainMatch,
    InvariantViolation,
    evaluate_chain_playbooks,
    evaluate_invariants,
    load_chain_playbooks,
    load_invariants,
)
from jamie.proactive.cve import CveReachabilityFinding, analyze_cve_reachability


class HuntReport(StrictModel):
    target: str
    languages_detected: list[str]
    graph_summary: dict[str, Any]
    playbooks_loaded: int
    chain_matches: list[ChainMatch] = []
    invariant_violations: list[InvariantViolation] = []
    cve_source: str = "none"  # "none" | "offline_osv" | "online_osv" | "offline_and_online_osv"
    cve_findings: list[CveReachabilityFinding] = []
    arena_verdicts: list[ArenaVerdict] = []
    total_llm_cost_usd: float = 0.0
    new_fingerprints: list[str] = []


def _run_arena_batch(
    matches: list[ChainMatch],
    *,
    repo_root: Path,
    models_path: Path,
    red_profile: str,
    skeptic_profile: str,
    max_budget_usd: float,
) -> tuple[list[ArenaVerdict], float]:
    cfg = load_models_config(models_path)
    r_prof = red_profile if red_profile in cfg.profiles else next(iter(cfg.profiles.keys()))
    s_prof = skeptic_profile if skeptic_profile in cfg.profiles else next(iter(cfg.profiles.keys()))
    router = ModelRouter(cfg, mission_id="proactive-hunt", redactor=Redactor())
    redactor = Redactor()
    verdicts: list[ArenaVerdict] = []
    spent = 0.0
    for m in matches:
        if max_budget_usd > 0 and spent >= max_budget_usd:
            break
        v = run_red_vs_skeptic_arena(
            m, repo_root=repo_root, router=router, redactor=redactor, red_profile=r_prof, skeptic_profile=s_prof
        )
        verdicts.append(v)
        spent += v.cost_usd
    return verdicts, round(spent, 6)


def _compute_fingerprints(report: HuntReport) -> list[str]:
    fps: list[str] = []
    for m in report.chain_matches:
        fps.append(f"chain:{m.playbook_id}:{m.entrypoint_id}")
    for v in report.invariant_violations:
        fps.append(f"inv:{v.invariant_id}:{v.location}")
    for c in report.cve_findings:
        fps.append(f"cve:{c.advisory_id}:{c.package_name}:{c.reachability}")
    for a in report.arena_verdicts:
        if a.status == "SURVIVED_SKEPTIC":
            fps.append(f"arena:{a.playbook_id}:{a.entrypoint_id}")
    return sorted(set(fps))


def run_proactive_hunt(
    target_repo: Path,
    *,
    extra_chains_dirs: list[Path] | None = None,
    invariants_path: Path | None = None,
    osv_dir: Path | None = None,
    osv_online: bool = False,
    models_path: Path | None = None,
    red_profile: str = "deep_reasoning",
    skeptic_profile: str = "reviewer_fast",
    max_budget_usd: float = 2.0,
) -> HuntReport:
    """Run all proactive white-box pillars: Context Graph -> Chains -> Invariants -> CVE Reachability -> optional Arena."""
    resolved = target_repo.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Hunt target does not exist: {target_repo}")
    graph = build_security_context_graph(resolved)
    playbooks = load_chain_playbooks(extra_dirs=extra_chains_dirs)
    matches = evaluate_chain_playbooks(graph, playbooks, resolved)

    violations: list[InvariantViolation] = []
    if invariants_path is not None:
        violations = evaluate_invariants(graph, load_invariants(invariants_path))

    if osv_dir is not None and osv_online:
        cve_source = "offline_and_online_osv"
    elif osv_dir is not None:
        cve_source = "offline_osv"
    elif osv_online:
        cve_source = "online_osv"
    else:
        cve_source = "none"
    cve_findings = analyze_cve_reachability(resolved, graph, osv_dir=osv_dir, osv_online=osv_online)

    verdicts: list[ArenaVerdict] = []
    spent = 0.0
    if models_path is not None and matches:
        verdicts, spent = _run_arena_batch(
            matches,
            repo_root=resolved,
            models_path=models_path,
            red_profile=red_profile,
            skeptic_profile=skeptic_profile,
            max_budget_usd=max_budget_usd,
        )

    return HuntReport(
        target=str(resolved),
        languages_detected=graph.languages_detected,
        graph_summary=graph.summary(),
        playbooks_loaded=len(playbooks),
        chain_matches=matches,
        invariant_violations=violations,
        cve_source=cve_source,
        cve_findings=cve_findings,
        arena_verdicts=verdicts,
        total_llm_cost_usd=spent,
    )


def run_watch_cycle(
    target_repo: Path,
    *,
    state_db: Path,
    **hunt_kwargs: Any,
) -> HuntReport:
    """Execute one incremental watch cycle, persisting seen fingerprints in SQLite to report only new drift."""
    state_db.parent.mkdir(parents=True, exist_ok=True)
    report = run_proactive_hunt(target_repo, **hunt_kwargs)
    all_fps = _compute_fingerprints(report)
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    conn = sqlite3.connect(str(state_db))
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS seen_findings (fingerprint TEXT PRIMARY KEY, first_seen_utc TEXT NOT NULL)"
        )
        existing = {row[0] for row in conn.execute("SELECT fingerprint FROM seen_findings").fetchall()}
        new_fps = [fp for fp in all_fps if fp not in existing]
        for fp in new_fps:
            conn.execute(
                "INSERT OR IGNORE INTO seen_findings (fingerprint, first_seen_utc) VALUES (?, ?)",
                (fp, now_iso),
            )
        conn.commit()
    finally:
        conn.close()
    return report.model_copy(update={"new_fingerprints": new_fps})
