from __future__ import annotations

import pytest

from cybersoc.rag.factory import create_retriever
from cybersoc.rag.retriever import reciprocal_rank_fusion, tokenize
from cybersoc.shared.contracts import KNOWLEDGE_SOURCES, RetrievalMode

MODES = [RetrievalMode.VECTOR, RetrievalMode.GRAPH, RetrievalMode.HYBRID]


def test_none_returns_nothing(retriever, alerts):
    assert retriever.retrieve("brute force", alert=alerts["alert:0001"], mode=RetrievalMode.NONE) == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("k", [1, 5, 12])
def test_one_item_per_document_best_first(retriever, alerts, mode, k):
    items = retriever.retrieve("brute force failed logins", alert=alerts["alert:0001"], mode=mode, k=k)
    assert 0 < len(items) <= k
    if mode != RetrievalMode.GRAPH:
        assert len(items) == k  # grouping chunks must not make the list shorter
    assert len({i.id for i in items}) == len(items)
    assert all("#" not in i.id and i.source in KNOWLEDGE_SOURCES and i.text for i in items)
    assert [i.score for i in items] == sorted((i.score for i in items), reverse=True)


def test_vector_mode_does_not_use_the_graph(retriever, alerts, monkeypatch):
    monkeypatch.setattr(retriever, "_graph", None)
    assert retriever.retrieve("phishing", alert=alerts["alert:0004"], mode=RetrievalMode.VECTOR)


def test_graph_mode_uses_neither_vectors_nor_bm25(retriever, alerts, monkeypatch):
    monkeypatch.setattr(retriever, "_embedder_factory", None)
    monkeypatch.setattr(retriever, "_bm25", None)
    ids = [i.id for i in retriever.retrieve("", alert=alerts["alert:0002"], mode=RetrievalMode.GRAPH)]
    assert "cve:CVE-2017-0144" in ids


def test_hybrid_calls_all_three_searches(retriever, alerts, monkeypatch):
    called = []
    for name in ("_vector_search", "_bm25_search", "_graph_search"):
        original = getattr(retriever, name)
        monkeypatch.setattr(retriever, name, lambda *a, _n=name, _o=original: (called.append(_n), _o(*a))[1])
    retriever.retrieve("phishing", alert=alerts["alert:0004"], mode=RetrievalMode.HYBRID)
    assert called == ["_vector_search", "_bm25_search", "_graph_search"]


def test_playbooks_are_found_for_matching_questions(retriever):
    question = "Which playbook helps with a phishing message that has a malicious attachment?"
    for mode in MODES:
        assert "playbook:phishing" in [i.id for i in retriever.retrieve(question, mode=mode)], mode


def test_empty_results(retriever):
    assert retriever.retrieve("zzz qqq", mode=RetrievalMode.GRAPH) == []
    assert retriever.retrieve("", mode=RetrievalMode.HYBRID) == []
    assert retriever.retrieve("phishing", k=0) == []


def test_reciprocal_rank_fusion():
    scores = reciprocal_rank_fusion([["a", "b"], ["b", "c"], ["b", "a"]])
    assert max(scores, key=scores.get) == "b"
    assert scores["a"] == pytest.approx((1 / 61 + 1 / 62) / (3 / 61))
    assert reciprocal_rank_fusion([["a"], ["a"]]) == {"a": pytest.approx(1.0)}
    assert reciprocal_rank_fusion([]) == {}


def test_tokenize_keeps_identifiers():
    assert tokenize("Which mitigations for CVE-2021-34527, T1021.002?") == ["mitigation", "cve-2021-34527", "t1021.002"]


def test_factory_builds_the_sample_index_without_network(settings, graph):
    for _ in range(2):  # the second time, the index already exists
        items = create_retriever(settings, graph=graph).retrieve("brute force", mode=RetrievalMode.HYBRID, k=5)
        assert "attack:T1110" in [i.id for i in items]
