# Person 2 progress: knowledge and agents

## Status: code finished, local measurements still to run

## Phases

- [x] Phase 1: ingest and preprocess knowledge base files (`data/knowledge/`)
- [x] Phase 2: embed and store in ChromaDB (`cybersoc.rag`). The real MiniLM index is **not built yet**: see below
- [x] Phase 3: graph store, NetworkX and Neo4j (`cybersoc.graph`). Neo4j is written but **not tested yet**: see below
- [x] Phase 4: retrieval, with none, vector, graph and hybrid modes
- [x] Phase 5: multi-agent and single-agent engine (`cybersoc.agents`)
- [x] Phase 6: seven playbooks
- [ ] Phase 7: retrieval evaluation. Questions and script are ready, results are **not run**
- [x] Phase 8: tests and documentation

## Not run, and why

The code was written in a cloud workspace without access to the MiniLM download, Docker Hub or the Ollama registry.
`scripts/knowledge/finish_local.ps1` runs these on Person 2's PC and pushes the results:

| Check | Result file |
|---|---|
| Index with the real MiniLM embedder | none, the index stays in `var/` |
| Neo4j gives the same results as NetworkX (16 queries) | `evaluation/retrieval/results/neo4j_parity.txt` |
| Retrieval comparison (48 questions) | `evaluation/retrieval/results/REPORT.md` |
| 11 sample alerts with a real model, both agent modes | `evaluation/retrieval/agent_smoke/README.md` |

## Checked together with Person 3's branch (37d8829)

In a temporary copy, the engine ran with the real guard and the real audit log on the 11 sample alerts, in the four
retrieval modes and both agent modes, with the mock model and the test embedder. No investigation failed.

## Contract requests

None. Notes for the integration:

- The engine has three limits of its own, read from the environment: `CYBERSOC_CONTEXT_TOKENS` (8192),
  `CYBERSOC_MODEL_TIMEOUT_S` (300) and `CYBERSOC_RUN_TIMEOUT_S` (900).
- With the **mock** model, most alerts end as out of scope. The mock always cites `evt:0001-1`, and the review refuses
  a verdict that cites no event of its own alert. This is expected.
- `Investigation.retrieved` can hold more than `top_k` items: exact threat-intelligence and graph matches are added to
  the `top_k` documents of the retriever.

## Needs human

- Run `scripts/knowledge/finish_local.ps1` once on the PC, then read the results.
- Read the seven playbooks. No human has reviewed them yet.
