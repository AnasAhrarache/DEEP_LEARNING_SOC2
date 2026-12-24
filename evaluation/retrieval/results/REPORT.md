# Retrieval comparison

Written by `run_eval.py` from `raw.jsonl`. Do not edit by hand.

48 questions, 4624 documents, embedder `all-MiniLM-L6-v2`, graph engine `networkx`, commit `cae3c1a`, Windows AMD64, Intel64 Family 6 Model 142 Stepping 12, GenuineIntel.

| Mode | Recall@5 (95% CI) | MRR@10 (95% CI) | Median latency | p95 latency |
|---|---|---|---|---|
| vector | 0.465 (0.33 to 0.60) | 0.371 (0.25 to 0.49) | 35.6 ms | 43.8 ms |
| graph | 0.552 (0.42 to 0.68) | 0.271 (0.20 to 0.33) | 0.3 ms | 4.6 ms |
| hybrid | 0.554 (0.43 to 0.68) | 0.495 (0.40 to 0.60) | 51.9 ms | 62.8 ms |

## Recall@5 by kind of question

| Kind | Questions | vector | graph | hybrid |
|---|---|---|---|---|
| mitigations | 6 | 0.00 | 1.00 | 0.08 |
| tactic | 4 | 0.25 | 0.75 | 0.25 |
| software | 4 | 0.05 | 0.90 | 0.39 |
| subtechniques | 4 | 0.50 | 0.62 | 0.69 |
| cve_weakness | 6 | 0.00 | 1.00 | 0.00 |
| product_weakness | 6 | 0.85 | 0.90 | 0.97 |
| description | 10 | 0.80 | 0.00 | 0.80 |
| playbook | 8 | 0.75 | 0.00 | 0.88 |

## How to read this

- **Bias:** most questions were made from official relationships, and the graph holds these same
  relationships. They may favour graph search, and hybrid search through it. The `description` and
  `playbook` questions were written by hand without the official names, which favours vector search.
- The sample is small. When two confidence intervals overlap widely, the difference is not established.
- These questions have no alert. With an alert, graph search also starts from its entities and events.
- Latency is the median of three runs per question, after one warm-up search.
