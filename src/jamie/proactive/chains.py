"""Pluggable YAML attack-chain playbooks & repo-specific architectural invariant evaluator."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from jamie.core.schemas import StrictModel
from jamie.graph.context_graph import ContextSlice, GraphEntrypoint, SecurityContextGraph, extract_context_slice


class ChainMatchRule(StrictModel):
    entrypoint_path_regex: str = ".*"
    http_methods: list[str] = []
    require_missing_auth: bool = False
    missing_callees_any: list[str] = []
    reaches_sink_kinds: list[str] = []
    iac_amplifiers: list[str] = []


class ChainPlaybook(StrictModel):
    id: str
    title: str
    severity: str = "high"
    cwes: list[str] = []
    match: ChainMatchRule
    red_team_focus: str
    skeptic_disproof_checklist: list[str] = []


class ChainMatch(StrictModel):
    playbook_id: str
    playbook_title: str
    severity: str
    cwes: list[str]
    entrypoint_id: str
    route_or_name: str
    context_slice: ContextSlice
    matched_reasons: list[str]
    red_team_focus: str
    skeptic_disproof_checklist: list[str]


class ArchInvariant(StrictModel):
    id: str
    description: str
    kind: str  # "require_auth_on_route" | "forbid_iac_rule" | "forbid_sink_in_entrypoint"
    pattern: str


class InvariantViolation(StrictModel):
    invariant_id: str
    description: str
    location: str
    detail: str


def default_chains_dir() -> Path:
    repo_dir = Path(__file__).resolve().parents[3] / "configs" / "chains"
    if repo_dir.is_dir():
        return repo_dir
    return Path(__file__).resolve().parents[1] / "bundled_configs" / "chains"


def load_chain_playbooks(extra_dirs: list[Path] | None = None, *, include_defaults: bool = True) -> list[ChainPlaybook]:
    """Load and validate YAML attack-chain playbooks from built-in and user-supplied directories."""
    dirs: list[Path] = []
    if include_defaults and default_chains_dir().is_dir():
        dirs.append(default_chains_dir())
    if extra_dirs:
        dirs.extend(extra_dirs)

    by_id: dict[str, ChainPlaybook] = {}
    for d in dirs:
        if not d.is_dir():
            raise FileNotFoundError(f"Chain playbook directory does not exist: {d}")
        for yf in sorted(d.glob("*.y*ml")):
            raw = yaml.safe_load(yf.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError(f"Chain playbook must be a YAML mapping: {yf}")
            pb = ChainPlaybook.model_validate(raw)
            by_id[pb.id] = pb
    return [by_id[k] for k in sorted(by_id.keys())]


def load_invariants(path: Path) -> list[ArchInvariant]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("invariants"), list):
        raise ValueError(f"Invariants file must contain an 'invariants' list: {path}")
    return [ArchInvariant.model_validate(item) for item in raw["invariants"]]


def _match_entrypoint(
    ep: GraphEntrypoint,
    pb: ChainPlaybook,
    graph: SecurityContextGraph,
) -> list[str] | None:
    rule = pb.match
    target_text = ep.route_path or ep.name
    if not re.search(rule.entrypoint_path_regex, target_text):
        return None
    if rule.http_methods and ep.http_method.upper() not in {m.upper() for m in rule.http_methods}:
        return None
    reasons: list[str] = [f"entrypoint '{ep.http_method} {target_text}' matched /{rule.entrypoint_path_regex}/"]
    if rule.require_missing_auth and ep.has_auth_guard:
        return None
    if rule.require_missing_auth:
        reasons.append("missing auth guard on entrypoint")
    if rule.missing_callees_any:
        callee_low = {c.lower() for c in ep.callees}
        if any(req.lower() in callee_low for req in rule.missing_callees_any):
            return None
        reasons.append(f"missing any of callees {rule.missing_callees_any}")
    ep_sinks = {s.kind for s in graph.sinks if s.file_path == ep.file_path}
    if rule.reaches_sink_kinds:
        hit_sinks = sorted(ep_sinks.intersection(rule.reaches_sink_kinds))
        if not hit_sinks:
            return None
        reasons.append(f"reaches sink kind(s): {hit_sinks}")
    if rule.iac_amplifiers:
        iac_ids = {a.rule_id for a in graph.iac_amplifiers}
        hit_iac = sorted(iac_ids.intersection(rule.iac_amplifiers))
        if hit_iac:
            reasons.append(f"IaC amplifier(s): {hit_iac}")
    return reasons


def evaluate_chain_playbooks(
    graph: SecurityContextGraph,
    playbooks: list[ChainPlaybook],
    repo_root: Path,
    *,
    max_slices_per_playbook: int = 5,
) -> list[ChainMatch]:
    """Deterministically evaluate pluggable attack-chain playbooks over a SecurityContextGraph."""
    matches: list[ChainMatch] = []
    for pb in playbooks:
        count = 0
        for ep in graph.entrypoints:
            if count >= max_slices_per_playbook:
                break
            reasons = _match_entrypoint(ep, pb, graph)
            if reasons is None:
                continue
            sl = extract_context_slice(graph, repo_root, ep)
            matches.append(
                ChainMatch(
                    playbook_id=pb.id,
                    playbook_title=pb.title,
                    severity=pb.severity,
                    cwes=pb.cwes,
                    entrypoint_id=ep.entrypoint_id,
                    route_or_name=f"{ep.http_method} {ep.route_path or ep.name}",
                    context_slice=sl,
                    matched_reasons=reasons,
                    red_team_focus=pb.red_team_focus,
                    skeptic_disproof_checklist=pb.skeptic_disproof_checklist,
                )
            )
            count += 1
    return matches


def evaluate_invariants(graph: SecurityContextGraph, invariants: list[ArchInvariant]) -> list[InvariantViolation]:
    """Evaluate repo-specific architectural invariants deterministically against the Context Graph."""
    violations: list[InvariantViolation] = []
    for inv in invariants:
        if inv.kind == "require_auth_on_route":
            for ep in graph.entrypoints:
                target = ep.route_path or ep.name
                if re.search(inv.pattern, target) and not ep.has_auth_guard:
                    violations.append(
                        InvariantViolation(
                            invariant_id=inv.id,
                            description=inv.description,
                            location=f"{ep.file_path}:{ep.line_number}",
                            detail=f"Route '{ep.http_method} {target}' lacks an auth guard",
                        )
                    )
        elif inv.kind == "forbid_iac_rule":
            for amp in graph.iac_amplifiers:
                if re.search(inv.pattern, amp.rule_id):
                    violations.append(
                        InvariantViolation(
                            invariant_id=inv.id,
                            description=inv.description,
                            location=amp.file_path,
                            detail=f"Forbidden IaC rule triggered: {amp.rule_id}",
                        )
                    )
        elif inv.kind == "forbid_sink_in_entrypoint":
            for s in graph.sinks:
                if re.search(inv.pattern, s.kind):
                    violations.append(
                        InvariantViolation(
                            invariant_id=inv.id,
                            description=inv.description,
                            location=f"{s.file_path}:{s.line_number}",
                            detail=f"Forbidden sink kind '{s.kind}' ({s.symbol})",
                        )
                    )
    return violations
