from __future__ import annotations

from pathlib import Path

from cybersoc.shared.factory import Settings
from cybersoc.shared.ports import GraphStore

from .embedders import TEST_HASH, create_embedder
from .pipeline import (
    BUILD_COMMAND,
    KnowledgeError,
    ingest_samples,
    logs_collection,
    open_client,
    open_collection,
    preprocess,
    store,
)
from .retriever import HybridRetriever

SAMPLES = Path(__file__).resolve().parents[3] / "data" / "samples" / "knowledge.jsonl"


def create_retriever(settings: Settings, *, graph: GraphStore) -> HybridRetriever:
    client = open_client(settings.chroma_path)
    collection = open_collection(client, settings.collection_name)
    info = (collection.metadata or {}) if collection is not None else {}
    if settings.embedding_model == TEST_HASH and not (info.get("corpus") == "knowledge" and info.get("complete")
                                                      and info.get("embedding_model") == TEST_HASH):
        chunks = preprocess(ingest_samples(SAMPLES), chunk_size=settings.chunk_size,
                            chunk_overlap=settings.chunk_overlap)
        store(client, settings.collection_name, chunks, create_embedder(TEST_HASH), corpus="samples")
        collection = open_collection(client, settings.collection_name)
    elif collection is None or not info.get("complete"):
        raise KnowledgeError(f"The knowledge index in {settings.chroma_path} is missing or incomplete. "
                             f"Build it with: {BUILD_COMMAND}")
    elif info.get("embedding_model") != settings.embedding_model:
        raise KnowledgeError(f"The index was built with {info.get('embedding_model')!r}, but EMBEDDING_MODEL is "
                             f"{settings.embedding_model!r}. Build it again with: {BUILD_COMMAND}")
    logs = open_collection(client, logs_collection(settings.collection_name))
    if logs is None and (collection.metadata or {}).get("corpus") != "samples":
        raise KnowledgeError(f"The index has no SOC logs: it was built by an older version. Update it with: {BUILD_COMMAND}")
    return HybridRetriever(collection, lambda: create_embedder(settings.embedding_model), graph, logs=logs)
