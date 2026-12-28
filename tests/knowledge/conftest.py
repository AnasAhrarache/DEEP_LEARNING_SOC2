from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cybersoc.graph.factory import create_graph_store
from cybersoc.rag.embedders import HashEmbedder
from cybersoc.rag.pipeline import DATA_FILES, ingest, open_client, preprocess, store
from cybersoc.rag.retriever import HybridRetriever
from cybersoc.shared.contracts import Alert, Entity, Event, ModelResponse
from cybersoc.shared.factory import Settings

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def knowledge(tmp_path_factory) -> Path:
    """The knowledge folder as it is in Git: a local full import must not change the tests."""
    target = tmp_path_factory.mktemp("knowledge")
    source = ROOT / "data" / "knowledge"
    (target / "subset").mkdir()
    (target / "playbooks").mkdir()
    for name in DATA_FILES:
        (target / "subset" / f"{name}.json").write_bytes((source / "subset" / f"{name}.json").read_bytes())
    for file in (source / "playbooks").glob("*.md"):
        (target / "playbooks" / file.name).write_bytes(file.read_bytes())
    (target / "threat_intel.json").write_bytes((source / "threat_intel.json").read_bytes())
    return target


@pytest.fixture(scope="session")
def documents(knowledge):
    return ingest(knowledge)


@pytest.fixture
def settings(knowledge, tmp_path) -> Settings:
    return Settings(_env_file=None, knowledge_path=str(knowledge), chroma_path=str(tmp_path / "chroma"),
                    embedding_model="test-hash", graph_engine="networkx")


@pytest.fixture
def graph(settings):
    return create_graph_store(settings)


def written_collections(client, path: str, *names: str) -> list:
    """Close the client that wrote the index, then open the finished index, as the application does.

    With ChromaDB 1.5.9, searching with the client that has just written sometimes fails until the index is opened again
    ("Nothing found on disk", 6 of 368 indexes on a busy computer). The files are correct.
    """
    client.close()
    client = open_client(path)
    return [client.get_collection(name, embedding_function=None) for name in names]


@pytest.fixture
def retriever(settings, documents, graph):
    client = open_client(settings.chroma_path)
    store(client, "test", preprocess(documents, chunk_size=500, chunk_overlap=150), HashEmbedder())
    return HybridRetriever(*written_collections(client, settings.chroma_path, "test"), HashEmbedder, graph)


@pytest.fixture(scope="session")
def alerts() -> dict[str, Alert]:
    lines = (ROOT / "data" / "samples" / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    return {a.id: a for a in (Alert.model_validate_json(line) for line in lines if line.strip())}


@pytest.fixture
def alert() -> Alert:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    return Alert(
        id="alert:0042", timestamp=now, source="test", title="Brute Force on VPN",
        description="Many failed logins, then a success.",
        entities=[Entity(id="ip:198.51.100.7", type="ip", value="198.51.100.7"),
                  Entity(id="user:a.b", type="user", value="a.b"), Entity(id="host:WS-1", type="host", value="WS-1")],
        events=[Event(id="evt:0042-1", timestamp=now, message="Failed login for a.b from 198.51.100.7"),
                Event(id="evt:0042-2", timestamp=now, message="Successful login for a.b on WS-1")])


GOOD = {
    "TriageOutput": {"verdict": "true_positive", "severity": "high", "search_terms": ["password guessing"],
                     "reason": "Failures, then a success."},
    "AnalysisOutput": {"verdict": "true_positive", "severity": "high", "technique_ids": ["T1110"],
                       "evidence_ids": ["evt:0042-1"], "summary": "Password guessing succeeded.",
                       "claims": [{"text": "A login succeeded.", "source_ids": ["evt:0042-2"]}], "confidence": 0.9},
    "ResponseOutput": {"actions": [{"type": "block_ip", "target_id": "ip:198.51.100.7", "reason": "Stop the source.",
                                    "source_ids": ["playbook:brute_force"]}]},
}
GOOD["SingleOutput"] = GOOD["AnalysisOutput"] | GOOD["ResponseOutput"]


class ScriptedModel:
    """Answers by schema name. A list gives one answer per call; a callable may raise or wait."""

    def __init__(self, **answers) -> None:
        self.answers = {k: list(v) if isinstance(v, list) else v for k, v in (GOOD | answers).items()}
        self.calls: list[tuple[str, list]] = []

    def generate(self, messages, *, json_schema=None, max_tokens=512, temperature=0, seed=42):
        name = json_schema["title"]
        self.calls.append((name, messages))
        answer = self.answers[name]
        if isinstance(answer, list):
            answer = answer.pop(0)
        if callable(answer):
            answer = answer()
        return ModelResponse(text=answer if isinstance(answer, str) else json.dumps(answer), model="scripted")
