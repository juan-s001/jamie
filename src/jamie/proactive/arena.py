"""Multi-model Red-vs-Skeptic adversarial arena over White-Box Context Graph slices.

Winning pattern:
1. Red-Team LLM (any profile: Nemotron/Claude/Gemini/GPT/Ollama) proposes a concrete breach chain in strict JSON.
2. Deterministic hop validator rejects hallucinated file paths or out-of-range line numbers at $0.
3. Skeptic LLM (distinct model profile) tries to disprove the chain using the checklist and actual code slice.
4. Surviving findings are honestly classified `verification_level="architectural_risk"` (never `oracle_verified`).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jamie.core.schemas import StrictModel
from jamie.models.redactor import Redactor
from jamie.models.router import ModelRouter
from jamie.proactive.chains import ChainMatch


class CitedHop(StrictModel):
    file: str
    line: int
    reason: str = ""


class ArenaVerdict(StrictModel):
    playbook_id: str
    entrypoint_id: str
    status: str  # "SURVIVED_SKEPTIC" | "DISPROVED_BY_SKEPTIC" | "REJECTED_HALLUCINATED_HOP" | "REJECTED_INVALID_JSON"
    verification_level: str = "architectural_risk"
    red_model: str = ""
    skeptic_model: str = ""
    hypothesis_title: str = ""
    cited_hops: list[CitedHop] = []
    skeptic_rebuttal: str = ""
    recommended_fix: str = ""
    cost_usd: float = 0.0


def _strip_code_fence(text: str) -> str:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if len(lines) >= 3 and lines[-1].strip().startswith("```"):
            return "\n".join(lines[1:-1]).strip()
    return cleaned


def _parse_json_object(raw: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(_strip_code_fence(raw))
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _validate_hops_in_repo(raw_hops: Any, repo_root: Path) -> tuple[bool, list[CitedHop]]:
    if not isinstance(raw_hops, list) or not raw_hops:
        return False, []
    repo_resolved = repo_root.resolve()
    validated: list[CitedHop] = []
    for item in raw_hops:
        if not isinstance(item, dict):
            return False, []
        rel = str(item.get("file") or "").strip().replace("\\", "/")
        try:
            line = int(item.get("line") or 0)
        except (TypeError, ValueError):
            return False, []
        if not rel or line < 1:
            return False, []
        target = (repo_resolved / rel).resolve()
        if not target.is_relative_to(repo_resolved) or not target.is_file():
            return False, []
        total_lines = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
        if line > max(1, total_lines):
            return False, []
        validated.append(CitedHop(file=rel, line=line, reason=str(item.get("reason") or "")[:300]))
    return True, validated


def run_red_vs_skeptic_arena(
    match: ChainMatch,
    *,
    repo_root: Path,
    router: ModelRouter,
    redactor: Redactor,
    red_profile: str,
    skeptic_profile: str,
) -> ArenaVerdict:
    """Execute one Red-Team hypothesis + deterministic hop validation + Skeptic falsification round."""
    redacted_slice = redactor.redact_for_cloud(match.context_slice.code_excerpt)
    red_sys = (
        "You are Jamie's white-box Red-Team analyst. Analyze the code slice and return ONLY a strict JSON object: "
        '{"title": "...", "hops": [{"file": "rel/path.py", "line": 1, "reason": "..."}], "recommended_fix": "..."}. '
        "Cite ONLY real file paths and line numbers present in the slice."
    )
    red_user = (
        f"Chain Playbook: {match.playbook_title} ({match.playbook_id})\n"
        f"Entrypoint: {match.route_or_name}\n"
        f"Focus: {match.red_team_focus}\n"
        f"IaC amplifiers: {match.context_slice.iac_amplifiers}\n\n"
        f"Code slice:\n{redacted_slice}"
    )
    red_res = router.complete_sync(
        profile_name=red_profile, system_prompt=red_sys, user_prompt=red_user, actor="red_team"
    )
    total_cost = red_res.cost_usd
    red_obj = _parse_json_object(red_res.content)
    if red_obj is None:
        return ArenaVerdict(
            playbook_id=match.playbook_id,
            entrypoint_id=match.entrypoint_id,
            status="REJECTED_INVALID_JSON",
            red_model=red_res.model,
            cost_usd=round(total_cost, 6),
        )
    hops_ok, hops = _validate_hops_in_repo(red_obj.get("hops"), repo_root)
    if not hops_ok:
        return ArenaVerdict(
            playbook_id=match.playbook_id,
            entrypoint_id=match.entrypoint_id,
            status="REJECTED_HALLUCINATED_HOP",
            red_model=red_res.model,
            hypothesis_title=str(red_obj.get("title") or match.playbook_title)[:200],
            cost_usd=round(total_cost, 6),
        )

    checklist = "\n".join(f"- {c}" for c in match.skeptic_disproof_checklist)
    sk_sys = (
        "You are Jamie's independent Skeptic reviewer. Try to DISPROVE the Red-Team hypothesis using the code slice. "
        'Return ONLY strict JSON: {"confirmed_risk": true|false, "rebuttal": "..."}.'
    )
    sk_user = (
        f"Hypothesis: {red_obj.get('title')}\n"
        f"Cited hops: {[h.model_dump() for h in hops]}\n"
        f"Disproof checklist:\n{checklist}\n\n"
        f"Code slice:\n{redacted_slice}"
    )
    sk_res = router.complete_sync(
        profile_name=skeptic_profile, system_prompt=sk_sys, user_prompt=sk_user, actor="reviewer_engineer"
    )
    total_cost += sk_res.cost_usd
    sk_obj = _parse_json_object(sk_res.content)
    confirmed = isinstance(sk_obj, dict) and sk_obj.get("confirmed_risk") is True
    rebuttal = str(sk_obj.get("rebuttal") or "") if isinstance(sk_obj, dict) else "Unparseable skeptic output (fail-closed)"
    return ArenaVerdict(
        playbook_id=match.playbook_id,
        entrypoint_id=match.entrypoint_id,
        status="SURVIVED_SKEPTIC" if confirmed else "DISPROVED_BY_SKEPTIC",
        verification_level="architectural_risk",
        red_model=red_res.model,
        skeptic_model=sk_res.model,
        hypothesis_title=str(red_obj.get("title") or match.playbook_title)[:200],
        cited_hops=hops,
        skeptic_rebuttal=rebuttal[:500],
        recommended_fix=str(red_obj.get("recommended_fix") or "")[:500],
        cost_usd=round(total_cost, 6),
    )
