# Section 02 — Knowledge & Agents (Person 2)

## Scope

- Knowledge base: ingest, preprocess, embed, store (ChromaDB + NetworkX/Neo4j)
- RAG: vector, graph and hybrid retrieval
- Multi-agent investigation engine (triage, rag, knowledge_graph, threat_intel, investigation, response)
- Retrieval evaluation: precision@k, recall@k, MRR

## Paths owned

- `src/cybersoc/graph/` — graph store (NetworkX / Neo4j)
- `src/cybersoc/rag/` — retriever, embedder, ingest pipeline
- `src/cybersoc/agents/` — multi-agent engine
- `prompts/` — prompt templates
- `data/knowledge/` — Markdown and JSON knowledge files
- `evaluation/retrieval/` — retrieval evaluation scripts and results
- `tests/knowledge/` — unit and integration tests
- `scripts/knowledge/` — ingest, embed, evaluate scripts
- `requirements/knowledge.txt`

## Factory paths

```python
# TARGETS["retriever"]["real"] = "cybersoc.rag.factory:create_retriever"
def create_retriever(settings: Settings, *, graph: GraphStore) -> Retriever: ...

# TARGETS["graph"]["real"] = "cybersoc.graph.factory:create_graph_store"
def create_graph_store(settings: Settings) -> GraphStore: ...

# TARGETS["engine"]["real"] = "cybersoc.agents.factory:create_engine"
def create_engine(settings, *, model, retriever, graph, guard, audit) -> InvestigationEngine: ...
```

## Test conditions (CI)

- `embedding_model="test-hash"` — deterministic, offline
- `graph_engine="networkx"` — no Neo4j required
- Temporary `chroma_path`

## Progress

See `docs/progress/person2.md`.
