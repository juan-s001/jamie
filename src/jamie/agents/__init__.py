"""Declarative agent loader, AST route inventory, and Phase 1 specialist agents."""

from jamie.agents.ast_routes import RouteInventoryItem, discover_python_routes
from jamie.agents.loader import AgentSpec, load_agent_specs
from jamie.agents.phase1 import (
    AdvisoryManagerAgent,
    AdvisoryReviewerAgent,
    SecurityEngineerAgent,
    SweAgent,
    TestEngineerAgent,
    VerifierAgent,
)

__all__ = [
    "AdvisoryManagerAgent",
    "AdvisoryReviewerAgent",
    "AgentSpec",
    "RouteInventoryItem",
    "SecurityEngineerAgent",
    "SweAgent",
    "TestEngineerAgent",
    "VerifierAgent",
    "discover_python_routes",
    "load_agent_specs",
]
