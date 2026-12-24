"""What both engines share: the neighbour search and its limits."""
from __future__ import annotations

from abc import ABC, abstractmethod

from cybersoc.shared.contracts import Alert, GraphEdge, GraphNode, Subgraph

from .export import Edge, GraphExport, Node, alert_facts

MAX_DEPTH = 3
MAX_NODES = 200
MAX_EDGES_PER_NODE = 4  # at most 4 * limit edges in one answer


class BaseGraphStore(ABC):
    """An engine only provides small predefined reads and writes, so both give the same results."""

    def __init__(self, export: GraphExport) -> None:
        self.export = export

    def add_alert(self, alert: Alert) -> None:
        """Repeatable: the alert's previous facts are replaced, never duplicated."""
        nodes, edges = alert_facts(alert, self.export)
        self._replace_alert(alert.id, nodes, edges)

    def neighbors(self, node_id: str, *, depth: int = 1, limit: int = 50) -> Subgraph:
        """Breadth-first search in both directions. The closest nodes come first, the start node is number one."""
        depth, limit = max(0, min(depth, MAX_DEPTH)), max(1, min(limit, MAX_NODES))
        start = self._get(node_id)
        if start is None:
            return Subgraph()
        found, frontier = {start.id: start}, [start.id]
        for _ in range(depth):
            room = limit - len(found)
            if room <= 0 or not frontier:
                break
            level = self._next_level(frontier, list(found), room)
            found |= {n.id: n for n in level}
            frontier = [n.id for n in level]
        edges = self._edges_among(list(found), limit * MAX_EDGES_PER_NODE)
        return Subgraph(nodes=[GraphNode(id=n.id, label=n.label, properties=n.properties) for n in found.values()],
                        edges=[GraphEdge(source=s, target=t, type=k) for s, t, k in edges])

    @abstractmethod
    def _get(self, node_id: str) -> Node | None: ...

    @abstractmethod
    def _next_level(self, ids: list[str], seen: list[str], limit: int) -> list[Node]:
        """Unseen neighbours of `ids`, ordered by (rank, id)."""

    @abstractmethod
    def _edges_among(self, ids: list[str], limit: int) -> list[Edge]:
        """Edges with both ends in `ids`, ordered by (source, target, type)."""

    @abstractmethod
    def _replace_alert(self, alert_id: str, nodes: list[Node], edges: set[Edge]) -> None: ...
