from cybersoc.rag.pipeline import ingest
from cybersoc.shared.factory import Settings

from .export import build_export
from .store import BaseGraphStore


def create_graph_store(settings: Settings) -> BaseGraphStore:
    export = build_export(ingest(settings.knowledge_path))
    if settings.graph_engine == "neo4j":
        from .neo4j_store import Neo4jGraphStore
        return Neo4jGraphStore(export, uri=settings.neo4j_uri, user=settings.neo4j_user,
                               password=settings.neo4j_password)
    from .networkx_store import NetworkXGraphStore
    return NetworkXGraphStore(export)
