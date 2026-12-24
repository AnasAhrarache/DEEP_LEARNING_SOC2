from cybersoc.rag.pipeline import ingest
from cybersoc.shared.factory import Settings
from cybersoc.shared.ports import AuditSink, GraphStore, ModelClient, Retriever, SecurityGuard

from .engine import Engine
from .threat_intel import ThreatIntelIndex


def create_engine(settings: Settings, *, model: ModelClient, retriever: Retriever, graph: GraphStore,
                  guard: SecurityGuard, audit: AuditSink) -> Engine:
    return Engine(model=model, retriever=retriever, graph=graph, guard=guard, audit=audit,
                  intel=ThreatIntelIndex(ingest(settings.knowledge_path)))
