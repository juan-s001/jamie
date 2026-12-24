"""Tests for P2.2 Red Team Agent, Attack-Surface Graph, stigmergic scheduling, and reconciliation."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.loader import load_agent_specs
from jamie.agents.red_team import RedTeamAgent
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import Candidate
from jamie.graph.surface import AttackSurfaceGraph, SurfaceEdge, SurfaceNode, reconcile_dual_track
from jamie.policy.gateway import PolicyEngine
from jamie.policy.roe import load_roe

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_attack_surface_graph_stigmergic_scheduling_and_paths() -> None:
    g = AttackSurfaceGraph()
    g.add_node(SurfaceNode(node_id="svc:gw", kind="service", label="gateway", priority=1.0))
    g.add_node(SurfaceNode(node_id="ep:/api/a", kind="endpoint", label="/api/a", priority=1.0))
    g.add_node(SurfaceNode(node_id="ep:/api/b", kind="endpoint", label="/api/b", priority=1.2))
    g.add_node(SurfaceNode(node_id="db:main", kind="datastore", label="sqlite", priority=1.0))
    g.add_edge(SurfaceEdge(src="svc:gw", dst="ep:/api/a", relation="exposes"))
    g.add_edge(SurfaceEdge(src="ep:/api/a", dst="db:main", relation="accesses"))

    g.reinforce("ep:/api/a", delta=1.5)
    g.apply_decay(factor=0.8)
    top = g.top_prioritized(kind="endpoint", limit=2)
    assert top[0].node_id == "ep:/api/a"
    assert top[0].priority > top[1].priority

    paths = g.find_paths("svc:gw", "db:main")
    assert paths == [["svc:gw", "ep:/api/a", "db:main"]]


def test_dual_track_reconciliation_and_red_team_agent(tmp_path: Path) -> None:
    specs = load_agent_specs(REPO_ROOT / "configs")
    assert "red_team" in specs

    c_static_1 = Candidate(
        finding_id="s-1",
        asset_id="app",
        sink_symbol="get_rec",
        file_path="api.py",
        cwe="CWE-862",
        title="Missing authz",
        source_tool="ast_routes",
    )
    c_static_2 = Candidate(
        finding_id="s-2",
        asset_id="app",
        sink_symbol="legacy",
        file_path="old.py",
        cwe="CWE-79",
        title="Legacy output",
        source_tool="semgrep",
    )
    c_dyn_1 = Candidate(
        finding_id="d-1",
        asset_id="app",
        sink_symbol="get_rec",
        file_path="api.py",
        cwe="CWE-862",
        title="Observed unauth access",
        source_tool="recon",
    )
    rec = reconcile_dual_track([c_static_1, c_static_2], [c_dyn_1])
    assert len(rec.matched_keys) == 1
    assert rec.static_only_ids == ["s-2"]
    assert rec.dynamic_only_ids == []

    bb = Blackboard(tmp_path / "bb.db")
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    policy = PolicyEngine(roe, blackboard=bb)
    rt = RedTeamAgent(mission_id=roe.mission_id, blackboard=bb, policy=policy)

    repo = tmp_path / "svc"
    repo.mkdir()
    (repo / "routes.py").write_text(
        "@app.route('/api/open')\ndef open_ep():\n    return 'ok'\n\n"
        "@app.route('/api/closed')\n@require_auth\ndef closed_ep():\n    return 'ok'\n",
        encoding="utf-8",
    )
    graph = rt.map_repository_surface(repo)
    plan = rt.plan_campaign(graph)
    assert plan.prioritized_endpoints[0] == "/api/open"
    bb.close()
