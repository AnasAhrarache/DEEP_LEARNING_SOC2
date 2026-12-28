"""Step 5 of the RAG pipeline: retrieve. Vector, graph or hybrid search over the stored documents."""
from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Iterable
from typing import Any

from cybersoc.shared.contracts import Alert, RetrievalMode, RetrievedItem
from cybersoc.shared.ports import GraphStore

from .documents import Lexicon
from .embedders import Embedder

RRF_K = 60  # usual constant of reciprocal rank fusion
MIN_LOG_SIMILARITY = 0.5  # cosine. Below, the past alert is about something else
LOG_QUERY_CHARS = 800  # MiniLM reads at most 256 tokens
_CANDIDATES = 20  # documents that each search gives to the fusion

_STOPWORDS = frozenset("""a an and are as at be by did do does for from has have how in into is it its of on or that the
their this to used uses using was were what when which who why will with you your should""".split())
# Weight of a relation when the search walks from a known document to its neighbour.
_WALK = {"COVERS": 0.8, "HAS_WEAKNESS": 0.6, "INDICATES": 0.5, "DESCRIBES": 0.5, "SUBTECHNIQUE_OF": 0.4,
         "IN_TACTIC": 0.4, "MITIGATES": 0.4, "CHILD_OF": 0.4, "USES": 0.4}


def tokenize(text: str) -> list[str]:
    words = (w.strip("._-") for w in re.findall(r"[a-z0-9][a-z0-9._-]*", text.lower()))
    return [_stem(w) for w in words if w and w not in _STOPWORDS]


def _stem(word: str) -> str:
    """Plural to singular, so that "mitigations" finds "Mitigation". Identifiers are left alone."""
    if word.isalpha() and len(word) > 4 and not word.endswith("ss"):
        if word.endswith("ies"):
            return word[:-3] + "y"
        if word.endswith("s"):
            return word[:-1]
    return word


def reciprocal_rank_fusion(rankings: Iterable[list[str]], k: int = RRF_K) -> dict[str, float]:
    """Sum of 1 / (k + rank), divided by the best possible value: 1.0 means first in every ranking."""
    rankings = list(rankings)
    scores: dict[str, float] = {}
    for ranking in rankings:
        for rank, doc_id in enumerate(ranking, start=1):
            scores[doc_id] = scores.get(doc_id, 0.0) + 1 / (k + rank)
    best = len(rankings) / (k + 1)
    return {doc_id: score / best for doc_id, score in scores.items()}


class HybridRetriever:
    def __init__(self, collection: Any, embedder_factory: Callable[[], Embedder], graph: GraphStore | None, *,
                 logs: Any | None = None) -> None:
        from rank_bm25 import BM25Okapi
        self._collection = collection
        self._embedder_factory = embedder_factory
        self._embedder: Embedder | None = None  # loaded at the first vector search only
        self._graph = graph
        self._texts: list[str] = []
        self._docs: list[str] = []  # document of each chunk
        self._first: dict[str, int] = {}  # document -> its first chunk
        self._meta: dict[str, dict[str, Any]] = {}
        while True:
            page = collection.get(include=["documents", "metadatas"], limit=2000, offset=len(self._texts))
            if not page["ids"]:
                break
            for chunk_id, text, meta in zip(page["ids"], page["documents"], page["metadatas"], strict=True):
                doc_id, number = chunk_id.rsplit("#", 1)
                if number == "0":
                    self._first[doc_id] = len(self._texts)
                self._texts.append(text)
                self._docs.append(doc_id)
                self._meta[doc_id] = meta
        self._bm25 = BM25Okapi([tokenize(f"{self._meta[d]['title']} {d} {t}")
                                for d, t in zip(self._docs, self._texts, strict=True)])
        self._lexicon = Lexicon({d: [tuple(n) for n in json.loads(m["names"])] for d, m in self._meta.items()})
        # The logs of past alerts: same searches, separate index, same embedder.
        self._logs = HybridRetriever(logs, self._shared_embedder, None) if logs is not None and logs.count() else None
        self._title_words = {d: set(tokenize(f"{m['title']} {m['label']}")) for d, m in self._meta.items()}

    def retrieve(self, query: str, *, alert: Alert | None = None, mode: RetrievalMode = RetrievalMode.HYBRID,
                 k: int = 5) -> list[RetrievedItem]:
        """One item per document, best first. A higher score is better; scores of two modes cannot be compared."""
        if mode == RetrievalMode.NONE or k < 1:
            return []
        n = max(k, _CANDIDATES)
        if mode == RetrievalMode.VECTOR:
            found = self._vector_search(query, n)
        elif mode == RetrievalMode.GRAPH:
            found = self._graph_search(query, alert, n)
        else:
            searches = [self._vector_search(query, n), self._bm25_search(query, n),
                        self._graph_search(query, alert, n)]
            fused = reciprocal_rank_fusion([doc for doc, _, _ in s] for s in searches if s)
            # The text shown is the best chunk of the first search that found the document.
            chunks = {doc: chunk for s in reversed(searches) for doc, _, chunk in s}
            found = sorted(((d, score, chunks[d]) for d, score in fused.items()), key=lambda r: (-r[1], r[0]))
        return [self._item(doc, score, chunk) for doc, score, chunk in found[:k]]

    def similar_logs(self, alert: Alert, *, mode: RetrievalMode, k: int = 1) -> list[RetrievedItem]:
        """Past alerts whose logs look like those of this alert, in vector and hybrid modes.

        They are returned apart from the documents, so they never push a playbook or a technique out of the results.
        Graph mode has none: a past log has no relation in the graph, and this mode must not use vectors.
        """
        if self._logs is None or k < 1 or mode not in (RetrievalMode.VECTOR, RetrievalMode.HYBRID):
            return []
        query = "\n".join([alert.title, *(e.message for e in alert.events)])[:LOG_QUERY_CHARS]
        near = {doc: (score, text) for doc, score, text in self._logs._vector_search(query, _CANDIDATES)
                if score >= MIN_LOG_SIMILARITY and doc != alert.id}
        rankings = [list(near)]
        if mode == RetrievalMode.HYBRID:
            rankings.append([doc for doc, _, _ in self._logs._bm25_search(query, _CANDIDATES) if doc in near])
        fused = reciprocal_rank_fusion(rankings)
        best = sorted(fused, key=lambda d: (-fused[d], d))[:k]
        # The score is the cosine similarity: here it says how much two alerts look alike.
        return [self._logs._item(doc, near[doc][0], near[doc][1]) for doc in best]

    def _shared_embedder(self) -> Embedder:
        if self._embedder is None:
            self._embedder = self._embedder_factory()
        return self._embedder

    def _item(self, doc_id: str, score: float, text: str) -> RetrievedItem:
        meta = self._meta[doc_id]
        return RetrievedItem(id=doc_id, kind=meta["kind"], title=meta["title"], text=text, score=round(score, 6),
                             source=meta["source"])

    # Each search returns (document id, score, chunk text), best first, one entry per document.
    def _vector_search(self, query: str, n: int) -> list[tuple[str, float, str]]:
        if not query.strip():
            return []
        vector = self._shared_embedder()([query])[0]
        wanted, best = n * 4, {}
        while True:  # a long document can fill the first places with its chunks: ask for more until n documents
            wanted = min(wanted, len(self._texts))
            result = self._collection.query(query_embeddings=[vector], n_results=wanted,
                                            include=["documents", "distances"])
            for chunk_id, text, distance in zip(result["ids"][0], result["documents"][0], result["distances"][0],
                                                strict=True):
                best.setdefault(chunk_id.rsplit("#", 1)[0], (max(0.0, 1.0 - distance), text))
            if len(best) >= n or wanted >= min(len(self._texts), 2000):
                break
            wanted *= 2
        ranked = sorted(best.items(), key=lambda r: (-r[1][0], r[0]))
        return [(doc, score, text) for doc, (score, text) in ranked[:n]]

    def _bm25_search(self, query: str, n: int) -> list[tuple[str, float, str]]:
        words = tokenize(query)
        if not words:
            return []
        scores = self._bm25.get_scores(words)
        best: dict[str, tuple[float, str]] = {}
        for i in sorted(range(len(scores)), key=lambda i: (-scores[i], self._docs[i], i)):
            if scores[i] <= 0 or len(best) >= n:
                break
            best.setdefault(self._docs[i], (float(scores[i]), self._texts[i]))
        return [(doc, score, text) for doc, (score, text) in best.items()]

    def _graph_search(self, query: str, alert: Alert | None, n: int) -> list[tuple[str, float, str]]:
        """Start from the documents that the alert or the question names, then follow their relations.

        No vector is used. Words shared by the question and a title only order neighbours of similar weight.
        """
        seeds = self._alert_facts(alert) if alert else set()
        named = set(self._lexicon.find(query))
        # "Brute Force" inside "Brute Force: Password Spraying" stays a seed: both are named by the text.
        seeds |= named
        if not seeds:
            return []
        words = set(tokenize(query))
        scores: dict[str, float] = {}
        techniques: dict[str, float] = {}
        for seed in sorted(seeds):
            sub = self._graph.neighbors(seed, depth=1, limit=200)
            damping = 1 / (1 + math.log(max(1, len(sub.edges))))  # a node linked to everything says little
            for edge in sub.edges:
                if seed not in (edge.source, edge.target) or edge.type not in _WALK:
                    continue
                other = edge.target if edge.source == seed else edge.source
                gain = _WALK[edge.type] * (1.0 if edge.type == "COVERS" else damping)
                scores[other] = scores.get(other, 0.0) + gain
                if self._label(other) in ("Technique", "Tactic"):
                    techniques[other] = max(techniques.get(other, 0.0), gain)
        for doc in sorted(techniques, key=lambda d: (-techniques[d], d))[:10]:  # second step: playbooks only
            for edge in self._graph.neighbors(doc, depth=1, limit=30).edges:
                if edge.type == "COVERS" and edge.target == doc:
                    scores[edge.source] = scores.get(edge.source, 0.0) + 0.3 * techniques[doc]
        for doc in scores:
            if words:
                scores[doc] += 0.8 * len(words & self._title_words.get(doc, set())) / len(words)
        for seed in seeds:  # a document named by the text itself is the most certain result
            scores[seed] = scores.get(seed, 0.0) + 1.0
        ranked = sorted(((d, s) for d, s in scores.items() if d in self._first), key=lambda r: (-r[1], r[0]))
        return [(doc, score, self._texts[self._first[doc]]) for doc, score in ranked[:n]]

    def _alert_facts(self, alert: Alert) -> set[str]:
        """Documents linked directly to the alert, one of its events or one of its entities."""
        self._graph.add_alert(alert)
        own = {alert.id, *(e.id for e in alert.events), *(e.id for e in alert.entities)}
        edges = self._graph.neighbors(alert.id, depth=2, limit=200).edges
        linked = {e.target for e in edges if e.source in own and e.type in ("MENTIONS", "REFERS_TO", "MATCHES")}
        return linked - own

    def _label(self, doc_id: str) -> str:
        return self._meta[doc_id]["label"] if doc_id in self._meta else ""
