#!/usr/bin/env python3
"""Build the ChromaDB index from the knowledge folder. The first run downloads the embedding model (about 80 MB).

    python scripts/knowledge/build_index.py

Running it again writes only what changed. With GRAPH_ENGINE=neo4j, the graph is loaded too.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

from cybersoc.graph.factory import create_graph_store
from cybersoc.rag.embedders import create_embedder
from cybersoc.rag.pipeline import (
    KnowledgeError,
    ingest,
    ingest_logs,
    logs_collection,
    open_client,
    preprocess,
    store,
)
from cybersoc.shared.factory import Settings


def main() -> None:
    settings, start = Settings(), time.perf_counter()
    documents = ingest(settings.knowledge_path)
    print(f"ingest: {len(documents)} documents")
    missing = [n for n in ("attack", "cwe", "cve") if not (Path(settings.knowledge_path) / "full" / f"{n}.json").is_file()]
    if missing:
        print(f"WARNING: only the small subset of Git for {', '.join(missing)}. "
              "For the complete data: python scripts/knowledge/import_data.py")
    chunks = preprocess(documents, chunk_size=settings.chunk_size, chunk_overlap=settings.chunk_overlap)
    print(f"preprocess: {len(chunks)} chunks of at most {settings.chunk_size} characters")
    client, embedder = open_client(settings.chroma_path), create_embedder(settings.embedding_model)
    result = store(client, settings.collection_name, chunks, embedder, progress=True)
    print(f"embed and store: {result['written']} written, {result['deleted']} deleted, "
          f"{result['chunks'] - result['written']} unchanged ({time.perf_counter() - start:.0f} s)")
    logs = ingest_logs(settings.knowledge_path)
    result = store(client, logs_collection(settings.collection_name),
                   preprocess(logs, chunk_size=settings.chunk_size, chunk_overlap=settings.chunk_overlap), embedder)
    print(f"SOC logs, in their own index: {len(logs)} past alerts, {result['chunks']} chunks, {result['written']} written")
    if settings.graph_engine == "neo4j":
        create_graph_store(settings)
        print("graph: loaded in Neo4j")


if __name__ == "__main__":
    try:
        main()
    except (KnowledgeError, RuntimeError) as exc:
        sys.exit(f"ERROR: {exc}")
