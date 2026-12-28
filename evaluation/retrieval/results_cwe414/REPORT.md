# Retrieval comparison, repeated with an older CWE version

A repeat on another computer with CWE 4.14 instead of 5.1 (4,605 documents). The code before and after the addition of
the SOC logs gave the same documents for the 48 questions in the three modes. **The result to quote is the one in `../results/`.**
This one shows how much one small change of the knowledge base can move the numbers.

Written by `run_eval.py` from `raw.jsonl`. Do not edit by hand.

48 questions, 4605 documents, embedder `all-MiniLM-L6-v2`, graph engine `networkx`, commit `b08fae9`, Linux x86_64, x86_64.

| Mode | Recall@5 (95% CI) | MRR@10 (95% CI) | Median latency | p95 latency |
|---|---|---|---|---|
| vector | 0.459 (0.33 to 0.60) | 0.381 (0.26 to 0.50) | 94.1 ms | 101.8 ms |
| graph | 0.552 (0.42 to 0.68) | 0.271 (0.20 to 0.33) | 0.2 ms | 3.0 ms |
| hybrid | 0.654 (0.53 to 0.77) | 0.492 (0.39 to 0.60) | 110.4 ms | 118.7 ms |

## Recall@5 by kind of question

| Kind | Questions | vector | graph | hybrid |
|---|---|---|---|---|
| mitigations | 6 | 0.00 | 1.00 | 0.08 |
| tactic | 4 | 0.25 | 0.75 | 0.25 |
| software | 4 | 0.05 | 0.90 | 0.34 |
| subtechniques | 4 | 0.44 | 0.62 | 0.69 |
| cve_weakness | 6 | 0.00 | 1.00 | 0.83 |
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
