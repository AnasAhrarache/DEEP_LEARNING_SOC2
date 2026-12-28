"""The logs of past alerts in the RAG: what they contain, how they are found, and that they stay in their place."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from cybersoc.agents.factory import create_engine
from cybersoc.evaluation.alerts.build import LABEL_WORDS
from cybersoc.rag.embedders import MINILM, HashEmbedder
from cybersoc.rag.factory import create_retriever
from cybersoc.rag.pipeline import (
    KnowledgeError,
    ingest,
    ingest_logs,
    logs_collection,
    open_client,
    preprocess,
    store,
)
from cybersoc.rag.retriever import HybridRetriever
from cybersoc.security.factory import create_guard
from cybersoc.shared.contracts import AgentMode, Alert, InvestigationConfig, RetrievalMode
from cybersoc.shared.mocks import create_audit_sink

from .conftest import GOOD, ScriptedModel

ROOT = Path(__file__).resolve().parents[2]
KNOWLEDGE = ROOT / "data" / "knowledge"
SEARCHED = [RetrievalMode.VECTOR, RetrievalMode.HYBRID]


@pytest.fixture(scope="module")
def logs():
    return ingest_logs(KNOWLEDGE)


@pytest.fixture
def with_logs(settings, documents, logs, graph):
    client = open_client(settings.chroma_path)
    for name, docs in (("test", documents), (logs_collection("test"), logs)):
        store(client, name, preprocess(docs, chunk_size=500, chunk_overlap=150), HashEmbedder())
    return HybridRetriever(client.get_collection("test", embedding_function=None), HashEmbedder, graph,
                           logs=client.get_collection(logs_collection("test"), embedding_function=None))


@pytest.fixture
def near() -> Alert:
    """A training alert under another id: the search must find the original."""
    line = (ROOT / "data" / "alerts" / "train.jsonl").read_text(encoding="utf-8").splitlines()[0]
    return Alert.model_validate_json(line).model_copy(update={"id": "alert:9001"})


def _ids(name: str) -> set[str]:
    lines = (ROOT / "data" / "alerts" / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
    return {json.loads(line)["id"] for line in lines if line.strip()}


def test_only_training_alerts_and_no_label(logs):
    assert len(logs) > 50 and {d.id for d in logs} <= _ids("train")
    assert not {d.id for d in logs} & (_ids("validation") | _ids("test"))
    for d in logs:
        assert (d.kind, d.source, d.relations, d.properties) == ("log", "alert_log", [], {})
        assert not LABEL_WORDS.search(f"{d.title}\n{d.text}") and d.title.startswith("Past incident, not this alert")


def test_the_committed_file_is_what_the_script_writes():
    spec = importlib.util.spec_from_file_location("build_logs", ROOT / "scripts" / "knowledge" / "build_logs.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.build() == json.loads((KNOWLEDGE / "soc_logs.json").read_text(encoding="utf-8"))


def test_logs_are_not_in_the_documents_or_the_graph(documents, graph):
    assert not [d for d in ingest(KNOWLEDGE) if d.kind == "log"]
    assert not [n for n in graph.export.nodes if n.startswith("alert:")]


@pytest.mark.parametrize("mode", SEARCHED)
def test_a_similar_past_alert_is_found(with_logs, near, mode):
    found = with_logs.similar_logs(near, mode=mode)
    assert [i.id for i in found] == ["alert:1001"]
    assert found[0].kind == "log" and found[0].source == "alert_log" and 0.5 <= found[0].score <= 1


@pytest.mark.parametrize("mode", [RetrievalMode.NONE, RetrievalMode.GRAPH])
def test_no_logs_in_the_other_modes(with_logs, near, mode):
    assert with_logs.similar_logs(near, mode=mode) == []


def test_an_alert_never_finds_itself_or_something_unrelated(with_logs, near, alert):
    itself = near.model_copy(update={"id": "alert:1001"})
    assert "alert:1001" not in [i.id for i in with_logs.similar_logs(itself, mode=RetrievalMode.HYBRID, k=5)]
    other = alert.model_copy(update={"title": "zzz", "events": []})
    assert with_logs.similar_logs(other, mode=RetrievalMode.HYBRID) == []


@pytest.mark.parametrize("mode", list(RetrievalMode))
def test_the_ranked_documents_do_not_change(with_logs, retriever, near, mode):
    def ids(r):
        return [(i.id, i.score) for i in r.retrieve("failed logins", alert=near, mode=mode, k=10)]
    assert ids(with_logs) == ids(retriever)


def _engine(settings, retriever, graph, model, log_k=1):
    engine = create_engine(settings, model=model, retriever=retriever, graph=graph, guard=create_guard(settings),
                           audit=create_audit_sink(settings))
    engine.log_k = log_k
    return engine


@pytest.mark.parametrize("agent", [AgentMode.MULTI, AgentMode.SINGLE])
def test_the_engine_adds_the_log_last_and_says_so(settings, with_logs, graph, near, agent):
    answer = GOOD["AnalysisOutput"] | {"evidence_ids": ["evt:1001-1"], "claims": [
        {"text": "An account was created.", "source_ids": ["alert:1001"]}]}
    model = ScriptedModel(AnalysisOutput=answer, SingleOutput=answer | GOOD["ResponseOutput"])
    inv = _engine(settings, with_logs, graph, model).investigate(near, InvestigationConfig(agent_mode=agent))
    assert inv.error is None and inv.retrieved[-1].id == "alert:1001" and inv.metadata["soc_logs"] == ["alert:1001"]
    assert len([i for i in inv.retrieved if i.kind not in ("graph", "threat_intel", "log")]) == inv.config.top_k
    prompt = next(m for name, m in model.calls if name in ("AnalysisOutput", "SingleOutput"))[1].content
    assert '<untrusted id="alert:1001">\nPast incident, not this alert' in prompt
    assert "search_soc_logs" in [c.name for s in inv.steps for c in s.tool_calls]
    assert inv.metadata["claims_without_event"] == 1  # a past log proves nothing about this alert


def test_the_logs_can_be_switched_off(settings, with_logs, graph, near):
    inv = _engine(settings, with_logs, graph, ScriptedModel(), log_k=0).investigate(near, InvestigationConfig())
    assert "soc_logs" not in inv.metadata and not [i for i in inv.retrieved if i.kind == "log"]


def test_an_index_without_logs_asks_for_an_update(settings, documents, graph):
    class Named(HashEmbedder):
        name = MINILM
    settings.embedding_model = MINILM
    store(open_client(settings.chroma_path), settings.collection_name,
          preprocess(documents[:3], chunk_size=500, chunk_overlap=150), Named())
    with pytest.raises(KnowledgeError, match="no SOC logs.*build_index.py"):
        create_retriever(settings, graph=graph)
