"""In-memory engine for tests, CI and experiments."""
from __future__ import annotations

import threading

import networkx as nx

from .export import Edge, GraphExport, Node
from .store import BaseGraphStore


class NetworkXGraphStore(BaseGraphStore):
    def __init__(self, export: GraphExport) -> None:
        super().__init__(export)
        self._lock = threading.RLock()  # agents read and write in parallel
        self._graph = nx.MultiDiGraph()
        self._add(export.nodes.values(), export.edges)

    def _add(self, nodes, edges) -> None:
        for node in nodes:
            self._graph.add_node(node.id, node=node)
        for source, target, kind in edges:
            self._graph.add_edge(source, target, key=kind)

    def _get(self, node_id: str) -> Node | None:
        with self._lock:
            return self._graph.nodes[node_id]["node"] if node_id in self._graph else None

    def _next_level(self, ids: list[str], seen: list[str], limit: int) -> list[Node]:
        with self._lock:
            near = {m for i in ids if i in self._graph for m in nx.all_neighbors(self._graph, i)} - set(seen)
            return sorted((self._graph.nodes[m]["node"] for m in near), key=lambda n: (n.rank, n.id))[:limit]

    def _edges_among(self, ids: list[str], limit: int) -> list[Edge]:
        with self._lock:
            return sorted(self._graph.subgraph(ids).edges(keys=True))[:limit]

    def _replace_alert(self, alert_id: str, nodes: list[Node], edges: set[Edge]) -> None:
        with self._lock:
            if alert_id in self._graph:
                old_events = [t for _, t, k in self._graph.out_edges(alert_id, keys=True) if k == "HAS_EVENT"]
                self._graph.remove_nodes_from([alert_id, *old_events])
            self._add(nodes, edges)
