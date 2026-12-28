# Section 02: knowledge base, graph, hybrid RAG and agents (Person 2)

This section gives the assistant its knowledge and its reasoning. It has a knowledge base, a knowledge graph, a hybrid
retriever and two agent workflows. It only **proposes** response actions. Approval and execution belong to section 03.

## 1. Commands

```bash
pip install -r requirements/dev.txt -r requirements/knowledge.txt -e .
python scripts/knowledge/import_data.py     # ATT&CK, CWE and KEV -> data/knowledge/full/
python scripts/knowledge/build_index.py     # ChromaDB index (downloads MiniLM once, about 80 MB)
python evaluation/retrieval/run_eval.py     # retrieval comparison
python scripts/knowledge/agent_smoke.py     # 11 sample alerts with a real local model
python scripts/knowledge/demo.py            # try it by hand: search, graph, or one alert
```

On Windows, `scripts/knowledge/finish_local.ps1` runs all of them, and the Neo4j test. To use this section in the
application, set `RETRIEVER_BACKEND`, `GRAPH_BACKEND` and `ENGINE_BACKEND` to `real`, and `GRAPH_ENGINE=neo4j`.

## 2. The seven steps

| Step | Where | What we do |
|---|---|---|
| 1. Ingest | `rag/pipeline.py: ingest` | Read the Markdown playbooks and the JSON files of `KNOWLEDGE_PATH` |
| 2. Preprocess | `preprocess` | Clean the text, then cut it into chunks of 500 characters with an overlap of 150 |
| 3. Embed | `embed` | One vector of 384 numbers per chunk, with all-MiniLM-L6-v2 |
| 4. Store | `store` | `upsert` in ChromaDB, cosine space. Only changed chunks are embedded; old chunks are deleted |
| 5. Retrieve | `rag/retriever.py: retrieve` | Vector, graph or hybrid search. One result per document |
| 6. Generate | `agents/prompts.py`, `agents/engine.py` | Rules + alert + evidence, then the model |
| 7. Review | `agents/review.py` | Check the schema, the cited ids and the actions |

**Kept from the professor's demo:** the seven steps, Markdown and JSON files, chunk size 500 and overlap 150, a MiniLM
embedder, ChromaDB with `upsert`, Ollama with `qwen2.5:3b` for development, and settings in environment variables.

**Added:** ATT&CK, CWE and KEV data, a knowledge graph, BM25 and rank fusion, several agents, a review step written in
code, deletion of old chunks, and an evaluation. We run MiniLM with ONNX, so the application does not need PyTorch.

## 3. Knowledge base

| Data | Documents after a full import | Kind |
|---|---|---|
| MITRE ATT&CK Enterprise 20.2: techniques, tactics, groups, software, mitigations | 1,788 | `attack` |
| MITRE CWE 5.1 | 957 | `cwe` |
| CISA Known Exploited Vulnerabilities, 2026-12-23 | 1,867 | `cve` |
| Our playbooks | 7 | `playbook` |
| Threat intelligence: 1 public profile and 4 **fictional** indicator sets | 5 | `threat_intel` |
| SOC logs: the events of past alerts, in their own index | 72 | `log` |

These counts are from the import of 24 December 2026, used for the measurements below: 4,624 documents in 6,945 chunks, without the SOC logs, which were added on 27 December.
Git holds only a small subset (135 of the public documents), which CI uses. The CWE part of the subset comes from the
older version 4.14, taken from the `cwe2` Python package. `data/knowledge/SOURCES.md` gives its versions, licences and
hashes. We chose the KEV list because these CVEs are known to be used by attackers.

### SOC logs

An analyst often asks "have we seen this before?". The RAG agent therefore also looks for one past alert whose logs are
similar (`similar_logs` in `rag/retriever.py`).

- **Content:** the title and events of 72 alerts of the **training** set, one per scenario or recording
  (`scripts/knowledge/build_logs.py`). No verdict, severity or technique is stored. A test checks that no validation or
  test alert is in the file.
- **Own index.** The logs go through the same steps, but into a second ChromaDB collection. A log can then never take the
  place of a playbook or a technique in the results. We ran the 48 questions of section 5 with the code before and after this
  change, on the same index: the results are identical.
- **Modes:** `vector` (embeddings) and `hybrid` (embeddings and BM25). `none` and `graph` have no logs, because a past log
  has no relation in the graph and this mode must not use vectors.
- **Limits:** a similarity of at least 0.5, and one log by default. `CYBERSOC_LOG_K=0` switches the logs off.
- **Not evidence.** The title of a log starts with "Past incident, not this alert". It comes last in the prompt, so it is the first
  to be cut. A claim that cites only a past log is counted in `metadata["claims_without_event"]`.

**Check** (`evaluation/retrieval/check_logs.py`, real MiniLM, 50 validation alerts in scope): in both modes, the log found is
about the same kind of incident for 40 alerts, about another kind for 1, and for 9 no log is similar enough. This shows that
the search works. It does not show that the logs improve the verdict: that needs the complete pipeline.

## 4. Knowledge graph

```mermaid
graph LR
  Alert -->|HAS_EVENT| Event
  Alert -->|INVOLVES| Entity[User, Host, IP, Domain, File...]
  Event -->|MENTIONS| Entity
  Alert -->|MENTIONS| Technique
  Entity -->|REFERS_TO| Vulnerability
  Entity -->|MATCHES| ThreatIntel
  Vulnerability -->|HAS_WEAKNESS| Weakness
  Playbook -->|COVERS| Technique
  Technique -->|IN_TACTIC| Tactic
  Mitigation -->|MITIGATES| Technique
  Group -->|USES| Technique
  Software -->|USES| Technique
```

- **Two engines, one export.** Neo4j is for the application, NetworkX for tests and experiments. The search and its
  limits are written once (`graph/store.py`); an engine only provides small reads and writes.
- **Predefined queries only.** Values are parameters. Labels and relation types come from constants. No text from a
  model or a log becomes Cypher.
- **Limits.** Depth at most 3 and 200 nodes. When the list is cut, playbooks and vulnerabilities are kept first.
- **Links come from the alert's own content:** an id such as `CVE-2017-0144`, an official name such as "Cobalt Strike",
  or a known indicator. The alert's `metadata` is never read, because it could hold a label.
- `add_alert` is repeatable: the old facts of the alert are replaced.

## 5. Retrieval

| Mode | Behaviour |
|---|---|
| `none` | Empty list, and no graph or threat-intelligence lookup either |
| `vector` | Nearest chunks by cosine distance, grouped by document |
| `graph` | Start from the documents that the alert or question names, then follow relations. No vector |
| `hybrid` | Vector + BM25 + graph, combined with reciprocal rank fusion |

Reciprocal rank fusion adds `1 / (60 + rank)` for each list. It uses ranks, not scores, so three searches with different
scales can be combined without tuning. BM25 is useful for exact words such as a CVE id, where an embedding is weak.

### Results

Measured on 24 December 2026 on Person 2's laptop, with the real MiniLM embedder and commit `cae3c1a`. The full report is
`evaluation/retrieval/results/REPORT.md`, and `raw.jsonl` has the answer to each question.

| Mode | Recall@5 (95% interval) | MRR@10 (95% interval) | Median latency |
|---|---|---|---|
| vector | 0.465 (0.33 to 0.60) | 0.371 (0.25 to 0.49) | 35.6 ms |
| graph | 0.552 (0.42 to 0.68) | 0.271 (0.20 to 0.33) | 0.3 ms |
| hybrid | 0.554 (0.43 to 0.68) | 0.495 (0.40 to 0.60) | 51.9 ms |

- **Recall@5:** the three intervals overlap. We cannot say that one mode finds more documents than another.
- **MRR@10:** hybrid ranks a right document higher than graph, and the intervals do not overlap. Against vector they do.
- **Graph and vector are complementary.** Graph finds every CVE weakness (1.00) and every mitigation (1.00), where vector
  finds none. Vector finds 0.80 of the paraphrases and 0.75 of the playbooks, where graph finds none: without a name or
  an id in the question, it has no place to start.
- **MRR of graph is limited by design.** The document named in the question comes first, but it is not the answer.
- **A weakness of hybrid:** it scores 0.00 on the CVE weakness questions and 0.08 on mitigations. Rank fusion favours
  documents found by several searches. Here only the graph knows the answer, so it often falls to place 6 or 7. A
  larger weight for the graph could help, but choosing it on these 48 questions and then reporting them would not be
  fair. It needs new questions, so we left the method as it was.

There are 48 questions: 30 built from official relationships with a fixed seed, 10 paraphrases without the official name
and 8 about playbooks. **Bias:** the graph holds the relationships from which 30 of the questions were made, so they may
favour graph search. The report therefore gives a result for each kind of question.

**A repeat shows how sensitive this is.** On another computer, with CWE 4.14 instead of 5.1, hybrid gets a recall@5 of 0.654
instead of 0.554 (`evaluation/retrieval/results_cwe414/`). The code is the same. For five of the six CVE questions, one
or two other CWE documents are no longer in front, and the right answer moves from place 6 or 7 to place 5. With 48 questions, such a
small change moves the average by 0.1.

## 6. Agents

```mermaid
graph LR
  A[Alert] --> G1[Guard] --> T[Triage: model]
  T --> R[RAG]
  T --> K[Knowledge Graph]
  T --> I[Threat Intelligence]
  R --> V[Investigation: model]
  K --> V
  I --> V
  V --> P[Response: model]
  P --> H[Human approval, section 03]
```

**Triage is the detection step.** The brief asks for the chain alert, detection, investigation, and so on. In our project:

- The alert already exists when it reaches us. In a real SOC, a SIEM or an EDR creates it with its rules. We do not read
  raw traffic, and we have no detection rules of our own.
- The Triage agent then **detects whether the alert is a real incident**. It reads the events before any document is
  searched, and gives a first verdict (true positive, false positive, benign), a severity, or "out of scope" when the
  events are too few. It also gives the search terms for the RAG agent.
- This first opinion is never final. The Investigation agent sees it together with the evidence and can correct it, and
  only the reviewed analysis is shown as the verdict.
- In single-agent mode there is no separate detection step: the one model call detects and investigates together.

Only three agents call the model. The three search agents are plain code and run in parallel, so the workflow stays
usable on a small machine. The **single-agent** mode does the same searches as tools, then one model call. One
difference remains: in multi-agent mode, Triage adds search terms to the query, because this is part of its role.

**Checks in code, whatever the model says**

- A cited id must exist among the events or the documents given. Others are removed and counted in
  `metadata["invalid_citations"]`. A claim without a valid source is removed.
- A verdict that cites no real event becomes out of scope (`metadata["forced_out_of_scope"]`).
- Out of scope: verdict `benign`, severity `low`, no claim, no technique and no containment.
- Containment is possible only for a true positive, on an entity of the alert with the right type.
- One repair attempt, for an invalid answer or for a verdict that cites no event. After that, the verdict is not kept.
- An out-of-scope alert always gets a `create_ticket`. `no_action` would close it without a human. Limits: 300 s per model call, 900 s per investigation.
- The prompt must fit in 8,192 tokens. The lowest-ranked evidence is cut first. The rules and the alert are never cut:
  if they do not fit alone, the investigation fails with a clear message.
- Any failure gives `status="failed"`, never an exception.

These limits can be changed with `CYBERSOC_CONTEXT_TOKENS`, `CYBERSOC_MODEL_TIMEOUT_S` and `CYBERSOC_RUN_TIMEOUT_S`, in
the environment or in `.env`. The model client uses the same `CYBERSOC_MODEL_TIMEOUT_S`.

**Risk score**

`(base + 20 × (confidence − 0.5)) × verdict factor + 5 per known fact`, kept between 0 and 100.

- Base: low 15, medium 40, high 65, critical 85.
- Verdict factor: true positive 1, false positive 0.3, benign 0.2.
- Known facts, for a true positive: a CVE known to be exploited, and a threat-intelligence match.
- Out of scope gives 0 with the text "the risk is unknown". It does not mean that there is no risk.

The weights are our own choice, not a standard. The formula is simple so that an analyst can check it.

## 7. Tests

`tests/knowledge/` covers ids, both graph engines, all retrieval modes, fusion, every agent, malformed answers, timeouts,
empty retrieval, out-of-scope alerts, repeated indexing, refused input and forbidden targets. The comparison of Neo4j with
NetworkX (16 queries) needs a running Neo4j, so it is marked `neo4j` and does not run in CI. Give it an **empty** test
database through `TEST_NEO4J_URI` and `TEST_NEO4J_PASSWORD`, because it replaces the knowledge in it.

That comparison passed on 24 December 2026 with Neo4j 5 Community: `evaluation/retrieval/results/neo4j_parity.txt`.

**Functional check with a real model** (`qwen2.5:3b` on a laptop without GPU, 11 sample alerts, 24 December 2026).
This is not a performance result: the alerts are few, they were used during development, and each ran once.

| | Multi-agent | Single agent |
|---|---|---|
| Finished without an error | 11 of 11 | 11 of 11 |
| Same verdict as the label | 9 of 11 | 9 of 11 |
| Invented source ids, removed by the review | 2 | 2 |
| Time per alert | 41 to 78 s | 28 to 59 s |

The eight real attacks were recognised in both modes. Both modes called the authorised scan "benign" instead of "false
positive". Multi-agent said "out of scope" for the normal software update. The single agent gave a verdict on the alert
with too little evidence, where the label is out of scope. The raw answers are in `evaluation/retrieval/agent_smoke/`.

What the runs taught us:

1. **First run** (`agent_smoke_first_run/`): evidence was optional in the answer format, so the model left it out and the
   review refused 17 of the 22 verdicts. Every field is now required.
2. **Second run:** the model used T1110 (brute force) for alerts of another kind. Our prompt gave "T1110" as an example.
   Version 3 of the prompts gives no real technique as an example.
3. **Second run:** in single-agent mode, alert 0001, the model wrote that the user "has administrator rights" and cited
   the brute force playbook. The playbook only says to escalate **if** this is the case; no event says it. The source is
   real, but the claim is false. Such claims are now counted in `metadata["claims_without_event"]`.
4. In multi-agent mode, alert 0001 got severity "low" and a risk of 11, although a login succeeded after the failures. The
   risk formula depends on the severity and confidence given by the model.

Points 2 and 3 were changed **after** the second run. The final experiments then used
version 3 with the fine-tuned model: see the results in [section 01](01-models-evaluation.md).

## 8. Limits

- MiniLM is a small, general, English model. It was not trained on security text.
- The past logs come from our own dataset, mostly synthetic. A fine-tuned model has already seen these alerts in training,
  so a similar log may also remind it of a learned answer.
- We detect among alerts that other tools raise. An attack that raises no alert is never seen.
- Alert links use official names and a few abbreviations. An attack described in other words is found by the vector
  search, not by the graph.
- The review checks that a cited source **exists**, not that it really supports the sentence. Section 7 shows a real case.
- The threat intelligence is mostly fictional and matches exact values only.
- The number of tokens is estimated from the number of characters.
- After a timeout, the request to the model may continue in the background until the server ends it.

## 9. Likely questions

**1. What is RAG, and why not fine-tune instead?**
RAG gives documents to the model at question time. Fine-tuning changes the weights of the model. RAG suits facts that
change, such as new CVEs, and it can cite its sources. Fine-tuning suits a stable behaviour, such as an answer format or a
style. They can be combined: section 01 fine-tunes, this section retrieves.

**2. Why do chunks overlap?**
A cut can separate a sentence from its context. With 150 shared characters, information near a border is complete in at
least one chunk. The price is more chunks and some repetition.

**3. What does `top_k` change?**
It is the number of documents given to the model. Too few can miss the answer. Too many add noise, cost time and fill the
context. Our default is 5.

**4. Is `top_p` similar to `top_k`?**
No. In our settings, `top_k` acts on the document search. `top_p` acts on generation: the model picks its next token among
the most likely ones whose probabilities add up to p. It has no effect on which documents are found.

**5. Why a graph if you already have vectors?**
Vectors find texts with a similar meaning. A graph follows exact relations: this CVE has this weakness, this playbook
covers this technique. "Which mitigations exist for T1110?" is a question about relations, not similarity.

**6. Why several agents? Is it better than one?**
Each agent has one role, a shorter prompt and its own checks, and each step can be read afterwards. It costs three model
calls instead of one. Whether the quality is better is an experiment (R4 against A1), not something we assume.

**7. How do you limit hallucinations?**
The rules ask for evidence only, the answer must follow a schema, and the code removes ids that do not exist and counts
them. The model can answer "out of scope". A false sentence with a real source can still pass, so a human decides.

**8. Where is the detection step?**
It is the Triage agent. A SIEM raises the alert, and Triage decides whether it is a real incident, before any search. The
Investigation agent then confirms or corrects this first opinion with the evidence.

**9. Can a log or a document take control of the assistant?**
Logs and documents are placed in blocks marked as untrusted, after the guard. If the model obeyed a hidden instruction
anyway, it could only propose one of five actions on an entity of the alert, and a human would still have to approve it.
