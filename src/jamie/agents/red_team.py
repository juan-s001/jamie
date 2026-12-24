"""Phase 2 Red Team Agent: strategy, recon graph construction, and campaign prioritization."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.ast_routes import discover_python_routes
from jamie.agents.phase1 import BaseSpecialistAgent
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import StrictModel
from jamie.graph.surface import AttackSurfaceGraph, SurfaceEdge, SurfaceNode
from jamie.policy.gateway import PolicyEngine


class CampaignPlan(StrictModel):
    mission_id: str
    prioritized_endpoints: list[str]
    node_count: int


class RedTeamAgent(BaseSpecialistAgent):
    """Builds the Attack-Surface Graph and prioritizes assessment targets under PolicyEngine."""

    def __init__(self, *, mission_id: str, blackboard: Blackboard, policy: PolicyEngine) -> None:
        super().__init__(
            agent_id="red_team",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=False,
        )

    def map_repository_surface(self, repo_root: Path, *, service_id: str = "svc:app") -> AttackSurfaceGraph:
        self._authorize("repo.search")
        graph = AttackSurfaceGraph()
        graph.add_node(SurfaceNode(node_id=service_id, kind="service", label=repo_root.name, priority=1.0))

        for item in discover_python_routes(repo_root):
            ep_id = f"ep:{item.route_path}"
            base_priority = 2.0 if not item.has_auth_decorator else 1.0
            graph.add_node(
                SurfaceNode(
                    node_id=ep_id,
                    kind="endpoint",
                    label=item.route_path,
                    priority=base_priority,
                    metadata={"handler": item.function_name, "has_auth": item.has_auth_decorator},
                )
            )
            graph.add_edge(SurfaceEdge(src=service_id, dst=ep_id, relation="exposes"))
        return graph

    def plan_campaign(self, graph: AttackSurfaceGraph, *, limit: int = 5) -> CampaignPlan:
        self._authorize("blackboard.read")
        top = graph.top_prioritized(kind="endpoint", limit=limit)
        return CampaignPlan(
            mission_id=self.mission_id,
            prioritized_endpoints=[n.label for n in top],
            node_count=len(graph.top_prioritized(limit=1000)),
        )
