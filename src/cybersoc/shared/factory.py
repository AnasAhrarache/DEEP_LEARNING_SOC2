"""The only place where sections are connected. Switching mock -> real is configuration."""
from dataclasses import dataclass
from importlib import import_module
from typing import Any, Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

from .ports import AuditSink, GraphStore, InvestigationEngine, ModelClient, Retriever, SecurityGuard

Backend = Literal["mock", "real"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    model_backend: Literal["mock", "basic", "real"] = "mock"
    retriever_backend: Backend = "mock"
    graph_backend: Backend = "mock"
    engine_backend: Backend = "mock"
    guard_backend: Backend = "mock"
    audit_backend: Backend = "mock"

    model_base_url: str = "http://localhost:11434/v1"
    model_name: str = "cybersoc-dev"  # made by scripts/shared/setup_ollama.py
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = ""
    graph_engine: Literal["neo4j", "networkx"] = "networkx"
    database_path: str = "var/cybersoc.db"
    alerts_path: str = "data/samples/alerts.jsonl"
    results_path: str = "data/samples/results_summary.json"

    # RAG settings, same names and values as in the professor's demo
    knowledge_path: str = "data/knowledge"
    chroma_path: str = "var/chroma"
    collection_name: str = "soc_knowledge"
    embedding_model: str = "all-MiniLM-L6-v2"  # "test-hash": offline embedder for tests
    chunk_size: int = 500  # characters
    chunk_overlap: int = 150  # characters


MOCK = "cybersoc.shared.mocks"
TARGETS = {
    "model": {"mock": f"{MOCK}:create_model_client",
              "basic": "cybersoc.shared.basic_model:create_model_client",
              "real": "cybersoc.models.factory:create_model_client"},
    "retriever": {"mock": f"{MOCK}:create_retriever",
                  "real": "cybersoc.rag.factory:create_retriever"},
    "graph": {"mock": f"{MOCK}:create_graph_store",
              "real": "cybersoc.graph.factory:create_graph_store"},
    "guard": {"mock": f"{MOCK}:create_guard",
              "real": "cybersoc.security.factory:create_guard"},
    "audit": {"mock": f"{MOCK}:create_audit_sink",
              "real": "cybersoc.audit.factory:create_audit_sink"},
    "engine": {"mock": f"{MOCK}:create_engine",
               "real": "cybersoc.agents.factory:create_engine"},
}


@dataclass
class Runtime:
    settings: Settings
    model: ModelClient
    graph: GraphStore
    retriever: Retriever
    guard: SecurityGuard
    audit: AuditSink
    engine: InvestigationEngine


def _create(kind: str, backend: str, *args: Any, **kwargs: Any) -> Any:
    module, function = TARGETS[kind][backend].split(":")
    return getattr(import_module(module), function)(*args, **kwargs)


def build_runtime(settings: Settings | None = None) -> Runtime:
    s = settings or Settings()
    model = _create("model", s.model_backend, s)
    graph = _create("graph", s.graph_backend, s)
    retriever = _create("retriever", s.retriever_backend, s, graph=graph)
    guard = _create("guard", s.guard_backend, s)
    audit = _create("audit", s.audit_backend, s)
    engine = _create("engine", s.engine_backend, s, model=model, retriever=retriever,
                     graph=graph, guard=guard, audit=audit)
    return Runtime(s, model, graph, retriever, guard, audit, engine)
