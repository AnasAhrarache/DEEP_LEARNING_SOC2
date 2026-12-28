# Person 2 progress: knowledge and agents

## Status: finished, ready for review

## Phases

- [x] Phase 1: ingest and preprocess knowledge base files (`data/knowledge/`)
- [x] Phase 2: embed and store in ChromaDB (`cybersoc.rag`). The real MiniLM index was built on Person 2's PC
- [x] Phase 3: graph store, NetworkX and Neo4j (`cybersoc.graph`). Neo4j gives the same results on 16 queries
- [x] Phase 4: retrieval, with none, vector, graph and hybrid modes
- [x] Phase 5: multi-agent and single-agent engine (`cybersoc.agents`)
- [x] Phase 6: seven playbooks
- [x] Phase 7: retrieval evaluation, 48 questions, in `evaluation/retrieval/results/`
- [x] Phase 8: tests and documentation

## Local checks (run on Person 2's PC by `scripts/knowledge/finish_local.ps1`)

| Check | State |
|---|---|
| Index with the real MiniLM embedder | Done, 6,945 chunks |
| Neo4j gives the same results as NetworkX | Passed |
| Retrieval comparison | Done: `evaluation/retrieval/results/REPORT.md` |
| 11 sample alerts with a real model, both agent modes | Done: `agent_smoke/README.md`. The first run showed a bug and is kept in `agent_smoke_first_run/`. Prompts version 3 came later and are **not run** with a real model yet |

## Checked together with Person 3's branch (37d8829)

In a temporary copy, the engine ran with the real guard and the real audit log on the 11 sample alerts, in the four
retrieval modes and both agent modes, with the mock model and the test embedder. No investigation failed.

## After the integration (27 December 2026)

- [x] SOC logs in the RAG, in their own index, with a check on the validation alerts
- [x] The Triage agent is documented as the detection step (section 6 of the document)

## Contract requests

None. Notes for the integration:

- The engine has three limits of its own, read from the environment: `CYBERSOC_CONTEXT_TOKENS` (8192),
  `CYBERSOC_MODEL_TIMEOUT_S` (300) and `CYBERSOC_RUN_TIMEOUT_S` (900).
- With the **mock** model, most alerts end as out of scope. The mock always cites `evt:0001-1`, and the review refuses
  a verdict that cites no event of its own alert. This is expected.
- `Investigation.retrieved` can hold more than `top_k` items: exact threat-intelligence and graph matches are added to
  the `top_k` documents of the retriever.

## Needs human

- Read the seven playbooks. No human has reviewed them yet.
