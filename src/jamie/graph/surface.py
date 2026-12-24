"""Attack-Surface Graph with stigmergic priority/decay scheduling and dual-track reconciliation."""

from __future__ import annotations

from collections import deque
from typing import Any

from jamie.core.schemas import Candidate, StrictModel


class SurfaceNode(StrictModel):
    node_id: str
    kind: str  # service | endpoint | datastore | identity
    label: str
    priority: float = 1.0
    metadata: dict[str, Any] = {}


class SurfaceEdge(StrictModel):
    src: str
    dst: str
    relation: str  # exposes | accesses | authenticates


class ReconciliationResult(StrictModel):
    matched_keys: list[tuple[str, str, str, str]]
    static_only_ids: list[str]
    dynamic_only_ids: list[str]


class AttackSurfaceGraph:
    """In-memory directed graph supporting multi-hop path discovery and stigmergic scheduling."""

    def __init__(self) -> None:
        self._nodes: dict[str, SurfaceNode] = {}
        self._adj: dict[str, list[SurfaceEdge]] = {}

    def add_node(self, node: SurfaceNode) -> None:
        self._nodes[node.node_id] = node
        self._adj.setdefault(node.node_id, [])

    def add_edge(self, edge: SurfaceEdge) -> None:
        if edge.src not in self._nodes or edge.dst not in self._nodes:
            raise KeyError(f"Both endpoints must exist in graph: {edge.src!r} -> {edge.dst!r}")
        self._adj[edge.src].append(edge)

    def reinforce(self, node_id: str, *, delta: float = 1.0) -> float:
        """Increase stigmergic priority on a productive node (e.g., confirmed finding)."""
        node = self._nodes[node_id]
        updated = round(max(0.05, node.priority + delta), 4)
        self._nodes[node_id] = node.model_copy(update={"priority": updated})
        return updated

    def apply_decay(self, *, factor: float = 0.85, floor: float = 0.05) -> None:
        """Apply exponential decay to all nodes so stale/unproductive leads cool down."""
        if not (0.0 < factor <= 1.0):
            raise ValueError("decay factor must be in (0.0, 1.0]")
        for nid, node in list(self._nodes.items()):
            decayed = round(max(floor, node.priority * factor), 4)
            self._nodes[nid] = node.model_copy(update={"priority": decayed})

    def top_prioritized(self, *, kind: str | None = None, limit: int = 10) -> list[SurfaceNode]:
        nodes = [n for n in self._nodes.values() if kind is None or n.kind == kind]
        nodes.sort(key=lambda n: (-n.priority, n.node_id))
        return nodes[:limit]

    def find_paths(self, start_id: str, target_id: str, *, max_depth: int = 6) -> list[list[str]]:
        """BFS enumeration of simple paths from `start_id` to `target_id` up to `max_depth`."""
        if start_id not in self._nodes or target_id not in self._nodes:
            return []
        results: list[list[str]] = []
        queue: deque[list[str]] = deque([[start_id]])
        while queue:
            path = queue.popleft()
            if len(path) - 1 > max_depth:
                continue
            current = path[-1]
            if current == target_id:
                results.append(path)
                continue
            for edge in self._adj.get(current, []):
                if edge.dst not in path:
                    queue.append([*path, edge.dst])
        return results


def reconcile_dual_track(
    static_candidates: list[Candidate],
    dynamic_candidates: list[Candidate],
) -> ReconciliationResult:
    """Reconcile static-analysis and dynamic-recon candidates by canonical dedup_key."""
    static_by_key = {c.dedup_key: c.finding_id for c in static_candidates}
    dynamic_by_key = {c.dedup_key: c.finding_id for c in dynamic_candidates}

    matched = sorted(set(static_by_key.keys()) & set(dynamic_by_key.keys()))
    static_only = sorted(fid for k, fid in static_by_key.items() if k not in dynamic_by_key)
    dynamic_only = sorted(fid for k, fid in dynamic_by_key.items() if k not in static_by_key)
    return ReconciliationResult(
        matched_keys=matched,
        static_only_ids=static_only,
        dynamic_only_ids=dynamic_only,
    )
