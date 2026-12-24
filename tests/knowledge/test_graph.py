from __future__ import annotations

import os

import pytest

from cybersoc.graph.export import LABEL_RANK, RELATION_TYPES, alert_facts
from cybersoc.graph.store import MAX_NODES

from .graph_queries import QUERIES


def test_knowledge_and_playbooks_are_linked(graph):
    sub = graph.neighbors("attack:T1110", depth=1, limit=200)
    edges = {(e.source, e.target, e.type) for e in sub.edges}
    assert ("playbook:brute_force", "attack:T1110", "COVERS") in edges
    assert ("attack:T1110.003", "attack:T1110", "SUBTECHNIQUE_OF") in edges
    assert ("attack:M1032", "attack:T1110", "MITIGATES") in edges
    assert {n.label for n in sub.nodes} <= set(LABEL_RANK) and {e.type for e in sub.edges} <= RELATION_TYPES


def test_vulnerability_leads_to_its_weakness(graph):
    edges = graph.neighbors("cve:CVE-2021-34527").edges
    assert any(e.type == "HAS_WEAKNESS" for e in edges)


def test_adding_an_alert_twice_creates_no_duplicate(graph, alerts):
    alert = alerts["alert:0002"]
    graph.add_alert(alert)
    first = graph.neighbors(alert.id, depth=2, limit=200)
    graph.add_alert(alert)
    assert graph.neighbors(alert.id, depth=2, limit=200) == first
    assert ("vulnerability:CVE-2017-0144", "cve:CVE-2017-0144", "REFERS_TO") in {
        (e.source, e.target, e.type) for e in first.edges}


def test_a_changed_alert_replaces_its_old_facts(graph, alerts):
    alert = alerts["alert:0001"]
    graph.add_alert(alert)
    graph.add_alert(alert.model_copy(update={"title": "x", "description": "y", "events": alert.events[:1]}))
    sub = graph.neighbors(alert.id)
    assert {n.id for n in sub.nodes if n.label == "Event"} == {"evt:0001-1"}
    assert not [e for e in sub.edges if e.type == "MENTIONS" and e.source == alert.id]


def test_metadata_never_creates_a_fact(graph, alert):
    plain = alert_facts(alert, graph.export)
    labelled = alert.model_copy(update={"metadata": {"technique": "T1486", "label": "Cobalt Strike"}})
    assert alert_facts(labelled, graph.export) == plain


def test_two_alerts_meet_on_the_same_host(graph, alerts):
    for a in ("alert:0002", "alert:0006"):
        graph.add_alert(alerts[a])
    assert {"alert:0002", "alert:0006"} <= {n.id for n in graph.neighbors("host:WS-014").nodes}


def test_limits(graph):
    assert len(graph.neighbors("attack:TA0008", depth=3, limit=99999).nodes) <= MAX_NODES
    assert [n.id for n in graph.neighbors("attack:T1110", limit=1).nodes] == ["attack:T1110"]
    assert graph.neighbors("nothing").nodes == []
    ids = [n.id for n in graph.neighbors("attack:T1110", limit=5).nodes]
    assert "playbook:brute_force" in ids  # the most useful neighbours survive a small limit


def test_hostile_node_id_is_only_a_value(graph):
    assert graph.neighbors("x'}) DETACH DELETE n //").nodes == []


def test_neo4j_queries_are_built_from_constants_only():
    from cybersoc.graph import neo4j_store as n
    assert set(n._WRITE_NODES) == set(LABEL_RANK) and set(n._WRITE_EDGES) == RELATION_TYPES
    for query in (n._GET, n._NEXT, n._EDGES, n._FORGET_ALERT, *n._WRITE_NODES.values(), *n._WRITE_EDGES.values()):
        assert "$" in query


def test_unreachable_neo4j_says_how_to_fix_it(settings):
    from cybersoc.graph.factory import create_graph_store
    settings.graph_engine, settings.neo4j_uri = "neo4j", "bolt://127.0.0.1:1"
    with pytest.raises(RuntimeError, match="docker compose"):
        create_graph_store(settings)


@pytest.mark.neo4j
def test_both_engines_give_the_same_results(settings, graph, alerts):
    """Needs an EMPTY test database: it loads the small subset. See docs/sections/02-knowledge-agents.md."""
    from cybersoc.graph.factory import create_graph_store
    settings.graph_engine = "neo4j"
    settings.neo4j_uri = os.environ["TEST_NEO4J_URI"]
    settings.neo4j_password = os.environ["TEST_NEO4J_PASSWORD"]
    neo = create_graph_store(settings)
    try:
        assert neo.load() is False  # already loaded: nothing is written again
        for engine in (graph, neo):
            for a in alerts.values():
                engine.add_alert(a)
                engine.add_alert(a)
        for node_id, depth, limit in QUERIES:
            expected = graph.neighbors(node_id, depth=depth, limit=limit)
            assert neo.neighbors(node_id, depth=depth, limit=limit) == expected, node_id
    finally:
        neo.close()
