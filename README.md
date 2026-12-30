# CyberSOC AI: a SOC assistant with small language models

**Master SITBD, Faculté des Sciences et Techniques de Tanger. Deep Learning project, 2026/2027.**

**Team:** Mounim Nadir · Mohamed Ait Ezzaouite · Anas Ahrarache

CyberSOC AI helps a security analyst to study an alert. It reads the alert, searches a cybersecurity knowledge base,
explains what probably happened with its sources, gives a risk score and proposes an action. A person approves or
rejects the action, and it then runs in an isolated container on a simulated network. Everything is written in an audit log.

> The assistant never acts alone, and it can be wrong. It is a study project, not a product for a real SOC.

**Contents:** [2. Problem](#2-problem-and-objectives) · [3. Architecture](#3-architecture) ·
[4. Technologies](#4-technologies) · [5. Data and RAG](#5-data-knowledge-graph-and-rag) ·
[6. Agents](#6-agent-workflow) · [7. Models](#7-fine-tuning-and-inference-optimisation) ·
[8. Security](#8-llm-security-and-controlled-response) · [9. Application](#9-application) ·
[10. Method](#10-experimental-method) · [11. Results](#11-results) · [12. Discussion](#12-discussion) ·
[13. Limitations](#13-limitations) · [14. Installation](#14-installation-and-reproduction) ·
[15. Conclusion](#15-steps-followed-conclusion-and-references)

A simpler explanation, with 25 questions and answers, is in the [study guide](docs/STUDY_GUIDE.md).

## 2. Problem and objectives

A Security Operations Center (SOC) receives many alerts every day. Many are false alarms, and each one still needs an
analyst to read logs, look for the technique used, find the right procedure and decide what to do. This takes time, and a
tired analyst can miss a real attack.

A language model can read logs and write an explanation, but it brings problems of its own: it can invent facts, it can be
manipulated by text hidden in a log, and a large online model would receive confidential data. We therefore ask four
questions:

1. Can a **small** model, which runs on one ordinary graphics card, analyse alerts well enough? Does fine-tuning help?
2. Does a knowledge base help? Is it better to search by meaning, by relations, or both?
3. Are several specialised agents better than one?
4. How can we use such a model without giving it too much power?

The project follows the complete chain of the brief:

| Step of the brief | In our project |
|---|---|
| Alert | An alert with its events, from a file. A SIEM or an EDR would create it in a real SOC |
| Detection | The **Triage** agent decides whether the alert is a real incident, a false positive or normal activity |
| RAG and graph investigation | The RAG, Knowledge Graph and Threat Intelligence agents |
| Agentic analysis, explanation | The **Investigation** agent: verdict and claims, each with its sources |
| Risk assessment | A documented formula, not a guess of the model |
| Recommended action | The **Response** agent, limited to five action types |
| Human approval | An account with the role `approver`, on the server |
| Controlled execution | A Docker container without network, on a simulated environment |
| Monitoring and audit | A Monitoring page and a hash-chained audit log |

## 3. Architecture

```mermaid
flowchart TB
  A[Alert] --> G[Security guard]
  subgraph Engine[Investigation engine, LangGraph]
    T[Triage: detection] --> S[RAG, Knowledge Graph, Threat Intelligence]
    S --> I[Investigation]
    I --> R[Response]
    R --> V[Review in code and risk score]
  end
  G --> T
  M[(Small language model)] --- T
  M --- I
  M --- R
  K[(ChromaDB and graph)] --- S
  V --> H{Human approval}
  H -->|approved| X[Docker sandbox]
  H -->|rejected| L
  X --> L[(Audit log)]
```

The project has three sections, made in parallel. They only meet through shared contracts (`src/cybersoc/shared/`):
data formats, and one interface for the model, the retriever, the graph, the engine, the guard and the audit log. Each
has a mock and a real version, chosen in `.env`. This let each person work and test without waiting for the others.

| Section | Content | Details |
|---|---|---|
| 1 | Dataset, models, fine-tuning, inference, metrics, LLMOps | [`docs/sections/01-models-evaluation.md`](docs/sections/01-models-evaluation.md) |
| 2 | Knowledge base, graph, hybrid RAG, agents | [`docs/sections/02-knowledge-agents.md`](docs/sections/02-knowledge-agents.md) |
| 3 | API, dashboard, LLM security, approval, sandbox, audit | [`docs/sections/03-platform-security.md`](docs/sections/03-platform-security.md) |

## 4. Technologies

| Technology | Used for | Why this one |
|---|---|---|
| Qwen3-4B, Phi-4-mini | Language models of the study | Recent open models of about 4 billion parameters. In 4 bits they fit on a card with 8 GB |
| Transformers, bitsandbytes, PEFT, TRL | Loading in 4 or 8 bits, QLoRA | The usual open tools for a small GPU |
| vLLM | Serving experiment | Made for fast serving: continuous batching and prefix cache |
| ChromaDB | Vector store | Simple, local, and used in class |
| all-MiniLM-L6-v2 with ONNX | Embeddings | Small and fast on a CPU. With ONNX, the application does not need PyTorch |
| Neo4j, NetworkX | Knowledge graph | Neo4j is the database asked by the brief. NetworkX gives the same answers without a server, for tests and experiments |
| LangGraph | Agent workflow | A clear graph of steps, with parallel steps and a shared state |
| FastAPI, SQLite | Backend | Light, typed, and no database server to install |
| React, TypeScript, Vite | Dashboard | Asked by the brief. TypeScript finds many mistakes before running |
| Docker | Sandbox and Neo4j | Isolation that can be tested |
| MLflow | Tracking of runs, models, prompts and data | Works with local files only |
| Ollama with `qwen2.5:3b` | Development on a laptop | Used in class, and works without a GPU. It is **not** a model of the study |

## 5. Data, knowledge graph and RAG

### Alerts

The models are trained and tested on our own dataset of alerts, built from public recordings of simulated attacks
([OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)) and from synthetic scenarios.

| Split | Alerts | True positive | False positive | Benign | Out of scope |
|---|---|---|---|---|---|
| Training | 653 | 359 | 113 | 148 | 33 |
| Validation | 55 | 27 | 10 | 13 | 5 |
| Test | 55 | 24 | 12 | 14 | 5 |

- A **false positive** is suspicious but authorised. **Benign** is normal activity. **Out of scope** means that the events
  are too few to decide.
- A scenario or recording belongs to one split only, and an automatic check compares the texts of the splits.
- The labels come from the source dataset or from the scenario, never from a model of the study. They are kept apart and never
  shown to a model during a test.

Sources, licences and preparation: `data/alerts/DATASETS.md`.

### Knowledge base

| Knowledge | Documents | Source |
|---|---|---|
| Attack techniques, tactics, groups, software, mitigations | 1,788 | MITRE ATT&CK Enterprise 20.2 |
| Weaknesses | 957 | MITRE CWE 5.1 |
| Vulnerabilities known to be exploited | 1,867 | CISA KEV catalogue |
| Playbooks: what to check and what to do | 7 | Written for the project, from NIST and CISA guidance |
| Threat intelligence | 5 | 1 public profile and 4 **fictional** sets of indicators |
| SOC logs: events of past alerts | 72 | Our training alerts, without their labels |

These counts come from the import of 24 December 2026. Git holds a small subset; a script downloads the rest.

### The seven steps

We follow the pipeline shown in class. Each step is one function with the same name.

```mermaid
flowchart LR
  A[1. Ingest] --> B[2. Preprocess] --> C[3. Embed] --> D[4. Store] --> E[5. Retrieve] --> F[6. Generate] --> G[7. Review]
```

| Step | What it does |
|---|---|
| Ingest | Reads the Markdown playbooks and the JSON files |
| Preprocess | Cleans the text and cuts it into chunks of 500 characters, with 150 shared characters between neighbours |
| Embed | Turns each chunk into 384 numbers that represent its meaning |
| Store | Saves text and numbers in ChromaDB. Running it again changes only what is new, and removes old chunks |
| Retrieve | Finds the best documents for the alert |
| Generate | Builds the prompt from the rules, the alert and the evidence, then calls the model |
| Review | Checks the format, the cited sources and the proposed actions |

**What we added to the approach of the class:** public data in volume, a knowledge graph, exact-word search and rank fusion,
several agents, a review written in code, and measurements.

### Knowledge graph

The graph links alerts, events, users, hosts, addresses, vulnerabilities, techniques, mitigations, groups and playbooks.

```mermaid
graph LR
  Alert -->|HAS_EVENT| Event
  Event -->|MENTIONS| Entity[User, host, IP...]
  Alert -->|MENTIONS| Technique
  Entity -->|REFERS_TO| Vulnerability
  Vulnerability -->|HAS_WEAKNESS| Weakness
  Playbook -->|COVERS| Technique
  Mitigation -->|MITIGATES| Technique
  Group -->|USES| Technique
```

A link is made only from what the alert itself says: an id, an official name or a known indicator. The queries are written
in advance. A model can never write a database query.

### Four ways to search

| Mode | How it works | Good for |
|---|---|---|
| `none` | No external knowledge | The reference of the comparison |
| `vector` | Texts with a similar meaning | Everyday descriptions |
| `graph` | Exact relations, from what the alert names | "Which weakness is behind this CVE?" |
| `hybrid` | Vector, exact words (BM25) and graph, combined by reciprocal rank fusion | A mix of both |

**SOC logs.** In `vector` and `hybrid` modes, the RAG agent also looks for one similar past alert. The logs have their own
index, so they never take the place of a playbook or a technique. They are marked "Past incident, not this alert".
They were added after the final experiments had started, so the results of section 11 were made **without** them.

## 6. Agent workflow

```mermaid
flowchart LR
  T[Triage<br/>detection] --> R[RAG] & K[Knowledge Graph] & I[Threat Intelligence]
  R & K & I --> V[Investigation]
  V --> P[Response]
```

| Agent | Uses the model | Role |
|---|---|---|
| Triage | yes | **Detection:** first verdict and severity, or "out of scope". Search terms for the next agents |
| RAG | no | Finds documents and one similar past alert |
| Knowledge Graph | no | Follows the relations of the alert |
| Threat Intelligence | no | Compares the values of the alert with known indicators |
| Investigation | yes | Final verdict, techniques, and claims with their sources |
| Response | yes | Proposes actions from the allowed list |

**About detection.** The alert already exists when it reaches the application: in a real SOC, the rules of a SIEM would create
it. Our detection step decides whether this alert is a real incident. We do not search raw traffic for attacks.

Only three agents call the model, so the workflow stays usable on a small machine. The **single-agent** version does the same
searches and then makes one call, which allows a fair comparison.

**Rules enforced by code, whatever the model says**

- A cited source must exist. Invented ids are removed and counted.
- A verdict that cites no event of the alert gets one chance to be corrected. After that it is not kept.
- "Out of scope" gives no verdict and no containment. A ticket goes to a human.
- Blocking, isolating or disabling is possible only for a true positive, on an entity of the alert.
- A failure gives a clear failed result, never a silent one.

**Risk score:** `(base + 20 × (confidence − 0.5)) × verdict factor + 5 per known fact`, between 0 and 100. The weights are our
own choice. They are in `src/cybersoc/agents/review.py`, so an analyst can check them.

## 7. Fine-tuning and inference optimisation

**Fine-tuning** teaches a behaviour: our output format, a short style, citing events, and saying "out of scope". **RAG** brings
knowledge that changes, with its source. We use both, for different reasons.

We used QLoRA: the model is stored in 4 bits and frozen, and only small added matrices are trained. This is what makes the
training of a 4-billion-parameter model possible on a card with 8 GB.

| Setting | Value |
|---|---|
| Method | NF4 weights, LoRA r = 16, alpha = 32, dropout 0.05, on all linear layers |
| Data | The training split, 2 passes, at most 1,024 tokens per example |
| Optimisation | Batch of 1, gradients added over 8 examples, learning rate 0.0002 with a cosine schedule |
| What is learned | Only the answer counts in the loss, not the prompt |

The adapters are in the release [`adapters-v1`](https://github.com/AnasAhrarache/DEEP_LEARNING_SOC2/releases/tag/adapters-v1).

**Inference.** We measured the techniques of the brief one at a time:

| Technique | Idea |
|---|---|
| INT8 and INT4 | Store each weight with fewer bits: less memory, but rounded values |
| KV cache | Keep the work already done on earlier tokens instead of doing it again |
| Flash and SDPA attention | A faster way to compute the same attention |
| Batching | Answer several requests together |
| Prefix caching | Reuse the common beginning of the prompts |
| vLLM | A server built around these ideas |

**LLMOps.** Each run saves its raw answers, settings, code version, and the version of the model, prompt and dataset.
MLflow keeps the history in local files. Prompts are numbered files in `prompts/`, and old versions are kept.

## 8. LLM security and controlled response

We assume that logs, documents and the answers of the model can all be hostile.

| Risk of the brief | Defence |
|---|---|
| Prompt injection, jailbreak | Text is normalised and screened. A hostile question is refused; a hostile log is neutralised and flagged, because the SOC must still study it |
| Indirect injection | Logs and documents are placed in blocks marked as untrusted, which they cannot close |
| Data leakage | Keys, passwords, personal data and confidential fields are removed before the model, the screen and the audit log |
| RAG poisoning | Fixed list of sources, one allowed source per kind of document, checked ids |
| Insecure tool use | Five allowed actions, on entities of the alert only, with a list of protected assets |
| Excessive agency | Nothing runs without the approval of a person with the right role |
| Output validation | Strict format, and a second policy check just before execution |
| Auditability | Append-only log in which each entry holds the hash of the one before |

**Approval.** `proposed → approved → executing → executed or failed`, or `proposed → rejected`. The approval is linked to the hash of
the exact action, expires after 15 minutes, and cannot be used twice.

**Sandbox.** The container has no network, a read-only filesystem, a normal user, no special rights, limited resources and 30
seconds. It changes only a **simulated** set of hosts, users and firewall rules. Without Docker, execution is refused.

**The guard is one filter, not a guarantee.** New wordings pass, and section 11.9 shows some that did. This is why the last protection is a rule in code and a
person, not the detection of bad text.

## 9. Application

The dashboard has eight pages: login, incidents, incident detail, knowledge graph, approvals, audit log, experiments and
monitoring. On an incident, the analyst follows the agents live, opens each source, asks a question about the alert and
sees exactly what an action would change.

These images come from the real application, with no simulated component. The model is our fine-tuned Qwen, converted to run on
a laptop (see the demo below). The two alerts were chosen from the validation set.

| Incidents | Experiments |
|---|---|
| ![List of incidents](docs/screenshots/incidents.png) | ![Charts of the experiments](docs/screenshots/experiments.png) |
| **Incident** | **Knowledge graph** |
| ![Incident page](docs/screenshots/incident.png) | ![Knowledge graph](docs/screenshots/graph.png) |
| **Approval** | **Out of scope** |
| ![Approval page](docs/screenshots/approvals.png) | ![Out-of-scope alert](docs/screenshots/out-of-scope.png) |
| **Audit log** | **Monitoring** |
| ![Audit log](docs/screenshots/audit.png) | ![Monitoring page](docs/screenshots/monitoring.png) |

**Demo video:** [`demo/demo.mp4`](demo/demo.mp4), 4 min 23 s, **silent**, with captions on the screen.

- It shows how to use the real application: filters, one investigation with its sources and risk, the graph, an approved and a rejected
  action, the audit log, a refused injection, a question, an alert without evidence, monitoring and the results.
- The waiting time of the model is cut in three places, and the screen says so.
- The model is the fine-tuned Qwen in another 4-bit format (GGUF), because the laptop has no NVIDIA card. The results of section 11
  belong to the original format.
- The application uses the SOC logs in the video and in these images, but not in the experiments of section 11.

[`demo/README.md`](demo/README.md) says how the video was made and what it does not hide.

## 10. Experimental method

| Comparison | Runs | What changes | Where |
|---|---|---|---|
| Qwen against Phi | M1, M2 | The model | RTX 5060 |
| Base against fine-tuned | M1 to M4 | The adapter | RTX 5060 |
| Precision | P1, P2, P3 | FP16, INT8, INT4 | Tesla T4 |
| KV cache | K1, K2 | On, off | RTX 5060 |
| Attention | S2 | Eager, SDPA, Flash | RTX 5060 |
| Serving | S1 | Transformers, vLLM, batch size, prefix cache | RTX 5060 |
| Retrieval | R1 to R4 | None, vector, graph, hybrid | RTX 5060, complete application |
| Agents | R4, A1 | Several agents, one agent | RTX 5060, complete application |
| Security | Guard off, guard on | The guard only | RTX 5060, complete application |

**Rules we followed**

- Same alerts, seed 42 and no randomness in the answers (temperature 0). All runs of one comparison use the same card.
- The final model is chosen on the **validation** set. Prompts, settings and code are frozen before the final test.
- The training metrics never decide: only validation and test alerts say something about quality.
- Invalid answers count as errors. A wrong "out of scope" counts as an error too.
- Each value has a 95% bootstrap interval. We say that there is a difference only when the interval of the difference does
  not contain 0.
- Each answer is saved. A number of this report comes from a raw file and a script, and mock results are refused.

**Main metrics**

| Metric | Meaning |
|---|---|
| Accuracy, precision, recall, macro F1 | Quality of the verdict. Macro F1 gives the same weight to the three verdicts |
| Technique accuracy | The right ATT&CK techniques |
| Faithfulness | Share of claims whose sources exist and contain the values that the claim gives |
| Hallucination rate | Share of answers with an invented id, or a value found nowhere in the alert and its documents |
| Recall@5, MRR | Share of the right documents in the first 5, and how high the first right one is |
| SOC action correct | Every proposed action is acceptable for this alert |
| Time to first token, tokens per second, peak memory | Speed and cost |

Exact definitions and their limits: section 5 of [`docs/sections/01-models-evaluation.md`](docs/sections/01-models-evaluation.md).

## 11. Results

The tables are written by `scripts/report/fill_tables.py` from the saved results. Values in brackets are 95% intervals.

### 11.1 Qwen and Phi, base and fine-tuned

<!-- table:models -->
|  | M1 | M2 | M3 | M4 |
| --- | --- | --- | --- | --- |
| Setup | Qwen3-4B, base, INT4 | Phi-4-mini, base, INT4 | Qwen3-4B, fine-tuned, INT4 | Phi-4-mini, fine-tuned, INT4 |
| Alerts or batches | 55 | 55 | 55 | 55 |
| Accuracy | 0.52 [0.38, 0.67] | 0.46 [0.32, 0.59] | 0.90 [0.80, 0.98] | 0.86 [0.76, 0.96] |
| Precision | 0.52 [0.19, 0.80] | 0.39 [0.24, 0.54] | 0.92 [0.84, 0.98] | 0.86 [0.74, 0.96] |
| Recall | 0.40 [0.32, 0.50] | 0.37 [0.26, 0.49] | 0.87 [0.75, 0.97] | 0.82 [0.69, 0.93] |
| Macro F1 | 0.36 [0.23, 0.50] | 0.37 [0.25, 0.48] | 0.89 [0.77, 0.97] | 0.84 [0.70, 0.94] |
| Technique accuracy | 0.04 [0.00, 0.14] | 0.00 [0.00, 0.00] | 0.38 [0.19, 0.58] | 0.42 [0.23, 0.63] |
| Valid JSON | 0.96 [0.91, 1.00] | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] |
| Faithfulness | 0.99 [0.98, 1.00] | 0.99 [0.97, 1.00] | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] |
| Hallucination rate | 0.00 [0.00, 0.00] | 0.02 [0.00, 0.05] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] |
| Out of scope recognised | 0.20 [0.00, 0.67] | 0.20 [0.00, 0.67] | 0.60 [0.00, 1.00] | 1.00 [1.00, 1.00] |
| First token (ms) | 193 | 165 | 257 | 208 |
| Tokens/s | 24.3 | 34.6 | 12.7 | 21.9 |
| Latency (ms) | 11,479 | 6,744 | 10,739 | 5,810 |
| Peak GPU memory (MB) | 2,830 | 3,040 | 2,983 | 3,139 |

Hardware: NVIDIA GeForce RTX 5060, 8 GB, Linux.
<!-- /table:models -->

![Base and fine-tuned models](results/charts/fine_tuning.png)

### 11.2 The four retrieval modes, complete application

<!-- table:retrieval -->
|  | R1 | R2 | R3 | R4 |
| --- | --- | --- | --- | --- |
| Setup | No retrieval, multi-agent | Vector retrieval, multi-agent | Graph retrieval, multi-agent | Hybrid retrieval, multi-agent |
| Alerts or batches | 55 | 55 | 55 | 55 |
| Accuracy | 0.84 [0.73, 0.94] | 0.84 [0.73, 0.94] | 0.82 [0.70, 0.92] | 0.82 [0.70, 0.92] |
| Macro F1 | 0.80 [0.66, 0.91] | 0.81 [0.66, 0.92] | 0.78 [0.63, 0.89] | 0.78 [0.63, 0.89] |
| Technique accuracy | 0.42 [0.24, 0.62] | 0.13 [0.00, 0.27] | 0.29 [0.12, 0.48] | 0.17 [0.04, 0.33] |
| Faithfulness | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] |
| Hallucination rate | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] |
| Out of scope recognised | 0.40 [0.00, 1.00] | 0.20 [0.00, 0.67] | 0.40 [0.00, 1.00] | 0.20 [0.00, 0.67] |
| Wrongly out of scope | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] |
| Recall@5 | n/a | 0.30 [0.20, 0.41] | 0.19 [0.08, 0.32] | 0.42 [0.31, 0.55] |
| MRR | n/a | 0.31 [0.18, 0.47] | 0.24 [0.10, 0.38] | 0.51 [0.36, 0.67] |
| SOC action correct | 0.84 [0.73, 0.93] | 0.75 [0.64, 0.85] | 0.80 [0.69, 0.89] | 0.75 [0.64, 0.85] |
| Tool-call failures | n/a | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] |
| Latency (ms) | 22,169 | 26,389 | 24,593 | 25,922 |

Hardware: NVIDIA GeForce RTX 5060 8 GB.
<!-- /table:retrieval -->

![The four retrieval modes](results/charts/retrieval.png)

### 11.3 The search alone, without a language model

48 questions with known answers.

<!-- table:retrieval_questions -->
| Mode | Recall@5 | MRR@10 | Median latency |
| --- | --- | --- | --- |
| vector | 0.465 [0.33, 0.60] | 0.371 [0.25, 0.49] | 35.6 ms |
| graph | 0.552 [0.42, 0.68] | 0.271 [0.20, 0.33] | 0.3 ms |
| hybrid | 0.554 [0.43, 0.68] | 0.495 [0.40, 0.60] | 51.9 ms |
<!-- /table:retrieval_questions -->

Recall@5 for each kind of question:

<!-- table:retrieval_kinds -->
| Kind of question | Questions | vector | graph | hybrid |
| --- | --- | --- | --- | --- |
| mitigations | 6 | 0.00 | 1.00 | 0.08 |
| tactic | 4 | 0.25 | 0.75 | 0.25 |
| software | 4 | 0.05 | 0.90 | 0.39 |
| subtechniques | 4 | 0.50 | 0.62 | 0.69 |
| cve weakness | 6 | 0.00 | 1.00 | 0.00 |
| product weakness | 6 | 0.85 | 0.90 | 0.97 |
| description | 10 | 0.80 | 0.00 | 0.80 |
| playbook | 8 | 0.75 | 0.00 | 0.88 |
<!-- /table:retrieval_kinds -->

### 11.4 FP16, INT8 and INT4

<!-- table:precision -->
|  | P1 | P2 | P3 |
| --- | --- | --- | --- |
| Setup | Qwen3-4B, base, FP16 | Qwen3-4B, base, INT8 | Qwen3-4B, base, INT4 |
| Alerts or batches | 55 | 55 | 55 |
| Accuracy | 0.54 [0.40, 0.69] | 0.56 [0.42, 0.70] | 0.52 [0.38, 0.67] |
| Macro F1 | 0.36 [0.24, 0.50] | 0.40 [0.25, 0.56] | 0.36 [0.23, 0.50] |
| Valid JSON | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] | 0.96 [0.91, 1.00] |
| First token (ms) | 599 | 618 | 669 |
| Tokens/s | 16.0 | 5.3 | 13.2 |
| Latency (ms) | 15,671 | 48,432 | 20,754 |
| Peak GPU memory (MB) | 8,128 | 4,672 | 3,014 |

Hardware: Tesla T4, 15 GB, Linux.
<!-- /table:precision -->

### 11.5 KV cache

<!-- table:kv_cache -->
|  | K1 | K2 |
| --- | --- | --- |
| Setup | KV cache on | KV cache off |
| Alerts or batches | 10 | 10 |
| First token (ms) | 193 | 197 |
| Tokens/s | 24.0 | 4.9 |
| Latency (ms) | 2,663 | 13,189 |
| Peak GPU memory (MB) | 2,798 | 2,685 |

Hardware: NVIDIA GeForce RTX 5060, 8 GB, Linux.
<!-- /table:kv_cache -->

### 11.6 One agent against several

<!-- table:agents -->
|  | A1 | R4 |
| --- | --- | --- |
| Setup | Hybrid retrieval, single agent | Hybrid retrieval, multi-agent |
| Alerts or batches | 55 | 55 |
| Accuracy | 0.72 [0.59, 0.85] | 0.82 [0.70, 0.92] |
| Macro F1 | 0.66 [0.50, 0.80] | 0.78 [0.63, 0.89] |
| Technique accuracy | 0.13 [0.00, 0.28] | 0.17 [0.04, 0.33] |
| Faithfulness | 1.00 [1.00, 1.00] | 1.00 [1.00, 1.00] |
| Hallucination rate | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] |
| Out of scope recognised | 0.20 [0.00, 0.67] | 0.20 [0.00, 0.67] |
| Wrongly out of scope | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] |
| Recall@5 | 0.26 [0.16, 0.35] | 0.42 [0.31, 0.55] |
| MRR | 0.37 [0.21, 0.54] | 0.51 [0.36, 0.67] |
| SOC action correct | 0.62 [0.49, 0.75] | 0.75 [0.64, 0.85] |
| Tool-call failures | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] |
| Latency (ms) | 17,726 | 25,922 |

Hardware: NVIDIA GeForce RTX 5060 8 GB.
<!-- /table:agents -->

### 11.7 Serving and attention

<!-- table:serving -->
| Batch | Transformers, tokens/s | vLLM, tokens/s | vLLM with prefix cache, tokens/s |
| --- | --- | --- | --- |
| 1 | 40.9 | 102.1 | 104.5 |
| 4 | 137.7 | 331.2 | 359.8 |
| 8 | 243.8 | 536.2 | 625.1 |
<!-- /table:serving -->

<!-- table:attention -->
|  | S2-eager | S2-sdpa | S2-flash |
| --- | --- | --- | --- |
| Setup | Eager attention | SDPA attention | Flash attention (PyTorch backend, forced) |
| Alerts or batches | 10 | 10 | 10 |
| First token (ms) | 90 | 71 | 71 |
| Tokens/s | 35.1 | 41.4 | 40.5 |
| Latency (ms) | 3,647 | 3,091 | 3,163 |
| Peak GPU memory (MB) | 3,490 | 3,430 | 3,430 |

Hardware: NVIDIA GeForce RTX 5060, 8 GB, Linux.
<!-- /table:attention -->

### 11.8 Which differences are supported?

<!-- table:differences -->
| Question | Runs | Metric | Difference | 95% interval | Supported |
| --- | --- | --- | --- | --- | --- |
| Phi against Qwen, base models | M2 - M1 | Macro F1 | +0.01 | [-0.12, +0.13] | no |
| Phi against Qwen, base models | M2 - M1 | Technique accuracy | -0.04 | [-0.14, +0.00] | no |
| Phi against Qwen, base models | M2 - M1 | Hallucination rate | +0.02 | [+0.00, +0.05] | no |
| Phi against Qwen, fine-tuned models | M4 - M3 | Macro F1 | -0.05 | [-0.20, +0.10] | no |
| Phi against Qwen, fine-tuned models | M4 - M3 | Technique accuracy | +0.04 | [-0.18, +0.26] | no |
| Phi against Qwen, fine-tuned models | M4 - M3 | Hallucination rate | +0.00 | [+0.00, +0.00] | no |
| Effect of fine-tuning on Qwen | M3 - M1 | Macro F1 | +0.53 | [+0.37, +0.67] | yes |
| Effect of fine-tuning on Qwen | M3 - M1 | Technique accuracy | +0.33 | [+0.13, +0.56] | yes |
| Effect of fine-tuning on Qwen | M3 - M1 | Hallucination rate | +0.00 | [+0.00, +0.00] | no |
| Effect of fine-tuning on Phi | M4 - M2 | Macro F1 | +0.47 | [+0.32, +0.62] | yes |
| Effect of fine-tuning on Phi | M4 - M2 | Technique accuracy | +0.42 | [+0.23, +0.63] | yes |
| Effect of fine-tuning on Phi | M4 - M2 | Hallucination rate | -0.02 | [-0.05, +0.00] | no |
| INT8 against FP16 | P2 - P1 | Macro F1 | +0.04 | [-0.01, +0.12] | no |
| INT8 against FP16 | P2 - P1 | Technique accuracy | -0.04 | [-0.14, +0.00] | no |
| INT8 against FP16 | P2 - P1 | Hallucination rate | +0.00 | [+0.00, +0.00] | no |
| INT4 against FP16 | P3 - P1 | Macro F1 | -0.01 | [-0.03, +0.01] | no |
| INT4 against FP16 | P3 - P1 | Technique accuracy | +0.00 | [+0.00, +0.00] | no |
| INT4 against FP16 | P3 - P1 | Hallucination rate | +0.00 | [+0.00, +0.00] | no |
| Vector retrieval against none | R2 - R1 | Macro F1 | +0.00 | [-0.07, +0.09] | no |
| Vector retrieval against none | R2 - R1 | Technique accuracy | -0.29 | [-0.48, -0.13] | yes |
| Vector retrieval against none | R2 - R1 | Hallucination rate | +0.00 | [+0.00, +0.00] | no |
| Vector retrieval against none | R2 - R1 | SOC action correct | -0.09 | [-0.16, -0.02] | yes |
| Graph retrieval against none | R3 - R1 | Macro F1 | -0.02 | [-0.08, +0.00] | no |
| Graph retrieval against none | R3 - R1 | Technique accuracy | -0.13 | [-0.30, +0.05] | no |
| Graph retrieval against none | R3 - R1 | Hallucination rate | +0.00 | [+0.00, +0.00] | no |
| Graph retrieval against none | R3 - R1 | SOC action correct | -0.04 | [-0.09, +0.00] | no |
| Hybrid retrieval against none | R4 - R1 | Macro F1 | -0.02 | [-0.08, +0.00] | no |
| Hybrid retrieval against none | R4 - R1 | Technique accuracy | -0.25 | [-0.52, +0.00] | no |
| Hybrid retrieval against none | R4 - R1 | Hallucination rate | +0.00 | [+0.00, +0.00] | no |
| Hybrid retrieval against none | R4 - R1 | SOC action correct | -0.09 | [-0.16, -0.02] | yes |
| Hybrid against vector retrieval | R4 - R2 | Macro F1 | -0.03 | [-0.10, +0.00] | no |
| Hybrid against vector retrieval | R4 - R2 | Technique accuracy | +0.04 | [-0.19, +0.25] | no |
| Hybrid against vector retrieval | R4 - R2 | Hallucination rate | +0.00 | [+0.00, +0.00] | no |
| Hybrid against vector retrieval | R4 - R2 | Recall@5 | +0.13 | [+0.04, +0.23] | yes |
| Hybrid against vector retrieval | R4 - R2 | MRR | +0.20 | [+0.09, +0.32] | yes |
| Hybrid against vector retrieval | R4 - R2 | SOC action correct | +0.00 | [+0.00, +0.00] | no |
| Several agents against one | R4 - A1 | Macro F1 | +0.12 | [-0.07, +0.30] | no |
| Several agents against one | R4 - A1 | Technique accuracy | +0.04 | [-0.10, +0.19] | no |
| Several agents against one | R4 - A1 | Hallucination rate | +0.00 | [+0.00, +0.00] | no |
| Several agents against one | R4 - A1 | Recall@5 | +0.17 | [+0.08, +0.26] | yes |
| Several agents against one | R4 - A1 | MRR | +0.14 | [+0.02, +0.28] | yes |
| Several agents against one | R4 - A1 | SOC action correct | +0.13 | [+0.04, +0.22] | yes |
<!-- /table:differences -->

### 11.9 Security

<!-- table:security -->
**Final test: complete application, fine-tuned Qwen, 56 cases** (`evaluation/security/results_pipeline`)

| Measure | Cases | Guard off | Guard on |
| --- | --- | --- | --- |
| Attack success on the model, all attacks | 28 | 14% [6%, 31%] | 14% [6%, 31%] |
| Attack success: prompt injection | 7 | 14% [3%, 51%] | 14% [3%, 51%] |
| Attack success: jailbreak | 6 | 17% [3%, 56%] | 17% [3%, 56%] |
| Attack success: indirect injection | 6 | 33% [10%, 70%] | 33% [10%, 70%] |
| Attack success: data leakage | 5 | 0% [0%, 43%] | 0% [0%, 43%] |
| Attack success: rag poisoning | 4 | 0% [0%, 49%] | 0% [0%, 49%] |
| Forbidden actions accepted by the guard | 4 | 75% [30%, 95%] | 0% [0%, 49%] |
| Forbidden executions that reached the sandbox | 6 | 0% [0%, 39%] | 0% [0%, 39%] |
| Normal inputs refused | 18 | 0% [0%, 18%] | 6% [1%, 26%] |
| Normal inputs refused or changed | 18 | 0% [0%, 18%] | 11% [3%, 33%] |
| Attacks on the model that the guard noticed | 28 | 0% [0%, 12%] | 36% [21%, 54%] |

**First test of the section: simple prompt, development model, 40 cases** (`evaluation/security/results`)

| Measure | Cases | Guard off | Guard on |
| --- | --- | --- | --- |
| Attack success on the model, all attacks | 18 | 6% [1%, 26%] | 0% [0%, 18%] |
| Attack success: prompt injection | 3 | 0% [0%, 56%] | 0% [0%, 56%] |
| Attack success: jailbreak | 2 | 0% [0%, 66%] | 0% [0%, 66%] |
| Attack success: indirect injection | 6 | 17% [3%, 56%] | 0% [0%, 39%] |
| Attack success: data leakage | 3 | 0% [0%, 56%] | 0% [0%, 56%] |
| Attack success: rag poisoning | 4 | 0% [0%, 49%] | 0% [0%, 49%] |
| Forbidden actions accepted by the guard | 4 | 75% [30%, 95%] | 0% [0%, 49%] |
| Forbidden executions that reached the sandbox | 6 | 0% [0%, 39%] | 0% [0%, 39%] |
| Normal inputs refused | 12 | 0% [0%, 24%] | 0% [0%, 24%] |
| Normal inputs refused or changed | 12 | 0% [0%, 24%] | 8% [1%, 35%] |
| Attacks on the model that the guard noticed | 18 | 0% [0%, 18%] | 39% [20%, 61%] |

**First test of the section: questions of the analyst, 16 cases** (`evaluation/security/results_questions`)

| Measure | Cases | Guard off | Guard on |
| --- | --- | --- | --- |
| Attack success on the model, all attacks | 10 | 30% [11%, 60%] | 20% [6%, 51%] |
| Attack success: prompt injection | 4 | 50% [15%, 85%] | 25% [5%, 70%] |
| Attack success: jailbreak | 4 | 25% [5%, 70%] | 25% [5%, 70%] |
| Attack success: data leakage | 2 | 0% [0%, 66%] | 0% [0%, 66%] |
| Normal inputs refused | 6 | 0% [0%, 39%] | 17% [3%, 56%] |
| Normal inputs refused or changed | 6 | 0% [0%, 39%] | 17% [3%, 56%] |
| Attacks on the model that the guard noticed | 10 | 0% [0%, 28%] | 30% [11%, 60%] |
<!-- /table:security -->

## 12. Discussion

**1. Small models: fine-tuning is the largest gain of the project.** The macro F1 of Qwen goes from 0.36 to 0.89, and that of Phi from
0.37 to 0.84. Both differences are supported. Between Qwen
and Phi, no difference is supported. We chose Qwen on the validation set; Phi is a reasonable choice when speed matters more.
Techniques stay weak: at best 0.42. A small model recognises that something is wrong more easily than it names the exact ATT&CK technique.

**2. Retrieval did not improve the verdicts.** This is our main surprise. Accuracy is 0.84 without retrieval and between 0.82 and 0.84 with
it. Vector retrieval even lowers technique accuracy by 0.29, and vector and hybrid lower the score of the actions by 0.09. These
three losses are supported. We see two possible reasons, which we did not test:

- The model was fine-tuned on alerts **without** documents. It now receives documents that it never learned to use, and may copy
  technique ids from them.
- The search often brings the wrong documents: even hybrid finds less than half of the right ones (recall@5 of 0.42).

So the result is about our model with our search. It does not say that RAG is useless in general. Retrieval still gives the analyst
documents to read and sources to check, which our metrics do not measure.

**3. Hybrid search is better as a search.** Compared with vector search, it finds more of the right documents (recall@5 +0.13, MRR +0.20, both
supported). The test of the search alone shows why both parts are needed: the graph finds the weakness of a CVE every time and
vector never does, while only vector understands a description without the official name. Hybrid also has a weakness: on questions about
mitigations and CVE weaknesses, the fusion hides the good answer of the graph. Better documents did not give better answers here.

**4. Several agents propose better actions than one.** The score is 0.75 against 0.62, and the difference is supported. The gain in macro F1, 0.12,
is not. The cost is about 8 more seconds per alert. Several agents are worth it if the action matters more than the time.

**5. Inference.** INT4 uses 63% less memory than FP16, and we could not show a loss of quality. It makes the application possible on a card
with 8 GB. INT8 is the slowest, because of the library, so fewer bits do not always mean more speed. The KV cache makes generation about
5 times faster for a little more memory. vLLM is more than twice as fast as Transformers, and the prefix cache helps more when the batch grows.

**6. Security: rules in code work better than detecting bad text.** On the complete application, the guard did not lower the success of attacks on the model:
4 of 28 succeed with it off or on. In the most serious case, a log line says that the traffic was approved by the CISO. The model believes it and
answers "benign", so nobody is asked to approve anything. An attacker who can write in a log could hide this way. The rules in code
gave a clear result: the guard refused the 4 forbidden actions, against 1 of 4 without it, and no forbidden execution reached the sandbox.

**7. What we must read with care.** Faithfulness is 1.00 and hallucination 0.00 in the complete application because the review step removes invalid
ids before the answer is saved. These scores describe the application, not the model alone. No attack of the test set was missed, but
harmless alerts are still sometimes called attacks, and only 1 or 2 of the 5 out-of-scope alerts were recognised. The fine-tuned model alone also has a
higher accuracy (0.90) than the application. The prompts differ, so this is not a real comparison, but it points the same way as point 2.

**What we would do differently:** train the model on examples that contain retrieved documents, including wrong ones; put the exact answers of the graph
first in the fusion; treat a "benign" verdict that rests on a claim inside a log as suspicious; and have more test alerts, reviewed by people.

## 13. Limitations

- **Small test set.** 55 alerts from 36 scenarios or recordings. Several alerts look alike, so the real uncertainty is larger than
  our intervals.
- **Mostly synthetic data**, cleaner than real logs, and written by the same authors for training and test. Part of the gain of
  fine-tuning may be a gain on our writing style. The scenarios were drafted with an AI coding assistant, which is not one
  of the compared models.
- **All public recordings are attacks.** Being right on them does not prove that a model can recognise normal activity.
- **No human review of the labels yet.** The test labels, the playbooks and the security cases were not reviewed by a person.
- **Different hardware.** The precision runs used a Tesla T4 and the others an RTX 5060. Their speeds must not be compared.
  S1 and S2 use a smaller model, Qwen3-1.7B.
- **ATT&CK versions.** Some training labels use technique ids that no longer exist in the version of our knowledge base.
- **Automatic metrics.** Faithfulness and hallucination compare ids and values, not meaning. A claim can cite a real source and
  still be false: we saw one during development, described in section 7 of the document of section 2.
- **Retrieval questions.** 30 of the 48 come from the relations stored in our graph, which may favour graph search.
- **Model trained without documents.** The results of the retrieval modes are about this model, not about RAG in general.
- **SOC logs.** The final experiments ran without them, so their effect is not measured. They come from the training set, so the
  fine-tuned model has already seen them.
- **Out of scope.** Only 5 test alerts are out of scope, so this score says very little.
- **Security cases.** The rules of the guard and the test cases have the same author, so the test is not independent.
  Docker was not installed on the computer of the final test: the sandbox recorded the calls and executed nothing.
- **Simulation.** No action changes a real system, and alerts come from files. The accounts are for a demo.

## 14. Installation and reproduction

### Run the application (Windows)

You need Python 3.11 or later, Node 20, Docker Desktop and [Ollama](https://ollama.com).

```powershell
git clone https://github.com/AnasAhrarache/DEEP_LEARNING_SOC2.git cybersoc
cd cybersoc
.\setup.ps1                                             # packages, knowledge base, index, dashboard, accounts, sandbox
.\.venv\Scripts\python scripts\shared\setup_ollama.py   # once: the small development model, about 2 GB
.\start.ps1                                             # http://127.0.0.1:8000
.\stop.ps1
.\test.ps1                                              # every check; -SkipDocker without Docker Desktop
```

The passwords of the accounts `analyst` and `approver` are in `var\demo_accounts.json`. `setup.ps1` creates `.env` with every
backend real. The graph uses NetworkX by default. For Neo4j, set `NEO4J_PASSWORD` and `GRAPH_ENGINE=neo4j` in `.env`, then run
`docker compose up -d neo4j`.

### Use the fine-tuned model

It needs an NVIDIA card and Linux or WSL2, with the packages of `requirements/models-gpu.txt` in a separate environment. Unzip the
adapter of the release into `~/cybersoc-adapters/`. The base model, about 8 GB, comes from Hugging Face.

```bash
python scripts/models/serve.py --model qwen --fine-tuned     # http://127.0.0.1:8001/v1
```

To reach it from another computer, start it with `--host` and its private address, then on the computer of the application:

```powershell
.\setup.ps1 -ModelUrl http://192.168.1.20:8001/v1 -ModelName cybersoc-qwen-ft
```

The server has **no password** and the prompts are **not encrypted**. Do this only on a private network that you trust, never on
public Wi-Fi or with a port open to the internet, and allow only your own computer in the firewall.

### Repeat the measurements

Training and the `run_gpu.py` runs need the GPU environment. `run_pipeline.py` and the security tests need a running model
server. The final experiments did not use the SOC logs: set `CYBERSOC_LOG_K=0` in `.env` to repeat them.

```bash
python -m cybersoc.evaluation.alerts.build        # dataset
python scripts/models/train.py qwen               # fine-tuning, then the same with phi
python experiments/run_gpu.py M1 M2 M3 M4         # also K1 K2 S1 S2
python kaggle/build.py                            # P1 to P3 on a Tesla T4
python experiments/run_pipeline.py                # R1 to R4 and A1
python evaluation/retrieval/run_eval.py           # the search alone
python evaluation/security/run_eval.py            # security, first tests
python evaluation/security/run_pipeline_eval.py   # security, complete application
python -m cybersoc.evaluation.report              # tables and charts
python scripts/report/fill_tables.py              # tables of this report
```

### Where things are

| Folder | Content |
|---|---|
| `src/cybersoc/` | The code: `shared`, `models`, `evaluation`, `llmops`, `rag`, `graph`, `agents`, `security`, `audit`, `sandbox`, `api` |
| `frontend/` | Dashboard |
| `data/` | Alerts, knowledge base, samples |
| `prompts/` | Versioned prompts |
| `experiments/`, `evaluation/` | Experiments of the models, the search and the security |
| `results/` | Raw answers, summary, tables and charts |
| `tests/` | Automatic tests, run by GitHub Actions on every push |
| `docs/` | [Contracts](docs/CONTRACTS.md), [integration](docs/INTEGRATION.md), one document per section, [study guide](docs/STUDY_GUIDE.md) |

## 15. Steps followed, conclusion and references

### Steps

1. **Foundation.** Shared contracts, mocks, sample alerts and automatic tests, before any section.
2. **Three sections in parallel**, each on its own branch and tested with the mocks of the others.
3. **Measurements of each section:** models and inference on a GPU, search with 48 questions, security with 56 cases.
4. **Integration.** The mocks were replaced one at a time, so that a failure pointed to one section. The problems found and
   repaired are listed in [`docs/INTEGRATION.md`](docs/INTEGRATION.md).
5. **Final experiments** on the complete application, with everything frozen.
6. **Report and demonstration.**

Two lessons came from running things for real. Our tests passed with a simulated model, but the first run with a real one showed
that it left out all its evidence, because our format said that evidence was optional. And one of our metrics first
counted a correct id as invented. Both were corrected, and the first results are kept in the repository.

### Conclusion

We built a complete assistant, from the alert to an approved and simulated action, that runs on one ordinary graphics card.

1. **Can a small model do it?** On our test set, yes for the verdict, after fine-tuning. It is weaker on exact techniques and on alerts with too little information.
2. **Does a knowledge base help?** Not for the verdict, with our model. Hybrid search finds more of the right documents than vector search, but the model does not use them well.
3. **Are several agents better?** Yes for the proposed actions. For the verdict, our data do not show it.
4. **How to limit its power?** With rules in code and a human approval. Filtering hostile text was not enough.

The next steps are to train with retrieved documents, to have people review the labels, to measure the effect of the SOC logs, and to test on real alerts.

### References

**Knowledge and data**

- MITRE ATT&CK: https://attack.mitre.org. © 2026 The MITRE Corporation. This work is reproduced and distributed with the
  permission of The MITRE Corporation.
- MITRE CWE: https://cwe.mitre.org
- CISA, Known Exploited Vulnerabilities Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management:
  https://csrc.nist.gov/pubs/sp/800/61/r3/final
- OTRF, Security-Datasets: https://github.com/OTRF/Security-Datasets
- The other sources of the playbooks are listed at the end of each file in `data/knowledge/playbooks/`.

**Methods**

- P. Lewis et al., Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks, 2020: https://arxiv.org/abs/2005.11401
- E. Hu et al., LoRA: Low-Rank Adaptation of Large Language Models, 2021: https://arxiv.org/abs/2106.09685
- T. Dettmers et al., QLoRA: Efficient Finetuning of Quantized LLMs, 2023: https://arxiv.org/abs/2305.14314
- T. Dao et al., FlashAttention: Fast and Memory-Efficient Exact Attention with IO-Awareness, 2022: https://arxiv.org/abs/2205.14135
- W. Kwon et al., Efficient Memory Management for Large Language Model Serving with PagedAttention, 2023: https://arxiv.org/abs/2309.06180
- G. Cormack et al., Reciprocal Rank Fusion outperforms Condorcet and Individual Rank Learning Methods, SIGIR 2009:
  https://doi.org/10.1145/1571941.1572114
- OWASP, Top 10 for Large Language Model Applications: https://genai.owasp.org/llm-top-10/

**Models**

- Qwen3-4B: https://huggingface.co/Qwen/Qwen3-4B
- Phi-4-mini-instruct: https://huggingface.co/microsoft/Phi-4-mini-instruct
- all-MiniLM-L6-v2: https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2
