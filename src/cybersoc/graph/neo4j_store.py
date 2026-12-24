"""Neo4j engine, used by the application.

Every query is written here. Values are always parameters; labels and relation types, which Cypher cannot take
as parameters, come only from the constants of export.py. No text from a model or a log becomes Cypher.
"""
from __future__ import annotations

import json
from typing import Any

from .export import LABEL_RANK, RELATION_TYPES, Edge, GraphExport, Node
from .store import BaseGraphStore

_BATCH = 1000
_TIMEOUT_S = 30

_CONSTRAINT = "CREATE CONSTRAINT soc_node_id IF NOT EXISTS FOR (n:SocNode) REQUIRE n.id IS UNIQUE"
_WRITE_NODES = {label: f"""
    UNWIND $rows AS row
    MERGE (n:SocNode {{id: row.id}})
    SET n:{label}, n.label = '{label}', n.rank = row.rank, n.title = row.title, n.props = row.props, n.origin = row.origin
    """ for label in LABEL_RANK}
_WRITE_EDGES = {kind: f"""
    UNWIND $rows AS row
    MATCH (a:SocNode {{id: row.source}}), (b:SocNode {{id: row.target}})
    MERGE (a)-[:{kind}]->(b)
    """ for kind in RELATION_TYPES}
_GET = "MATCH (n:SocNode {id: $id}) RETURN n.id AS id, n.label AS label, n.props AS props"
_NEXT = """
    MATCH (n:SocNode)-[]-(m:SocNode) WHERE n.id IN $ids AND NOT m.id IN $seen
    WITH DISTINCT m ORDER BY m.rank, m.id LIMIT $limit
    RETURN m.id AS id, m.label AS label, m.props AS props ORDER BY m.rank, m.id
    """
_EDGES = """
    MATCH (a:SocNode)-[r]->(b:SocNode) WHERE a.id IN $ids AND b.id IN $ids
    RETURN a.id AS source, b.id AS target, type(r) AS kind ORDER BY source, target, kind LIMIT $limit
    """
_FORGET_ALERT = """
    MATCH (a:SocNode:Alert {id: $id}) OPTIONAL MATCH (a)-[:HAS_EVENT]->(e:Event) DETACH DELETE a, e
    """
_DELETE_KNOWLEDGE = """
    MATCH (n:SocNode {origin: 'knowledge'}) WITH n LIMIT $limit DETACH DELETE n RETURN count(*) AS deleted
    """


class Neo4jGraphStore(BaseGraphStore):
    def __init__(self, export: GraphExport, *, uri: str, user: str, password: str) -> None:
        super().__init__(export)
        from neo4j import GraphDatabase
        self._driver = GraphDatabase.driver(uri, auth=(user, password), connection_timeout=5)
        try:
            self._driver.verify_connectivity()
        except Exception as exc:
            self._driver.close()
            raise RuntimeError(
                f"Neo4j does not answer at {uri} ({type(exc).__name__}). Start it with `docker compose up -d neo4j` "
                "and check NEO4J_PASSWORD in .env, or set GRAPH_ENGINE=networkx.") from exc
        self.load()

    def close(self) -> None:
        self._driver.close()

    def _run(self, query: str, **parameters: Any) -> list[Any]:
        from neo4j import Query
        with self._driver.session() as session:
            return list(session.run(Query(query, timeout=_TIMEOUT_S), parameters))

    def load(self) -> bool:
        """Load the export. Returns False when the database already holds exactly this version."""
        self._run(_CONSTRAINT)
        wanted = self.export.fingerprint
        current = self._run("MATCH (m:SocMeta {id: 'knowledge'}) RETURN m.fingerprint AS f")
        if current and current[0]["f"] == wanted:
            return False
        # The fingerprint is removed first, so that an interrupted load starts again next time.
        self._run("MATCH (m:SocMeta {id: 'knowledge'}) DELETE m")
        while self._run(_DELETE_KNOWLEDGE, limit=_BATCH)[0]["deleted"]:
            pass
        self._write(self.export.nodes.values(), self.export.edges, origin="knowledge")
        self._run("MERGE (m:SocMeta {id: 'knowledge'}) SET m.fingerprint = $f", f=wanted)
        return True

    def _write(self, nodes: Any, edges: Any, *, origin: str) -> None:
        for query, rows in self._batches(nodes, edges, origin):
            self._run(query, rows=rows)

    @staticmethod
    def _batches(nodes: Any, edges: Any, origin: str) -> list[tuple[str, list[dict[str, Any]]]]:
        groups: dict[str, list[dict[str, Any]]] = {}
        for n in nodes:
            groups.setdefault(_WRITE_NODES[n.label], []).append({
                "id": n.id, "rank": n.rank, "title": n.properties.get("title", ""),
                "props": json.dumps(n.properties, sort_keys=True), "origin": origin})
        for source, target, kind in sorted(edges):
            groups.setdefault(_WRITE_EDGES[kind], []).append({"source": source, "target": target})
        return [(q, rows[i:i + _BATCH]) for q, rows in groups.items() for i in range(0, len(rows), _BATCH)]

    def _replace_alert(self, alert_id: str, nodes: list[Node], edges: set[Edge]) -> None:
        def work(tx: Any) -> None:
            tx.run(_FORGET_ALERT, id=alert_id).consume()
            for query, rows in self._batches(nodes, edges, "alert"):
                tx.run(query, rows=rows).consume()
        with self._driver.session() as session:
            session.execute_write(work)

    def _get(self, node_id: str) -> Node | None:
        rows = self._run(_GET, id=node_id)
        return _node(rows[0]) if rows else None

    def _next_level(self, ids: list[str], seen: list[str], limit: int) -> list[Node]:
        return [_node(r) for r in self._run(_NEXT, ids=ids, seen=seen, limit=limit)]

    def _edges_among(self, ids: list[str], limit: int) -> list[Edge]:
        return [(r["source"], r["target"], r["kind"]) for r in self._run(_EDGES, ids=ids, limit=limit)]


def _node(row: Any) -> Node:
    return Node(row["id"], row["label"], json.loads(row["props"]))
