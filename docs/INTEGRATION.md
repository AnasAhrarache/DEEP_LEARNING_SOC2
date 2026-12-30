# Integration of the three sections (Part A)

> **Part B is done (27 December 2026).** The results are in [section 01](sections/01-models-evaluation.md) (models and
> application) and [section 03](sections/03-platform-security.md) (security). The Experiments page of the dashboard shows
> the final security test (`evaluation/security/results_pipeline/`) and the test of the analyst questions.

State on 26 December 2026. This page says how the sections were connected, what was checked with every backend real, what
was repaired, and what the next parts must know. The test alerts (`data/alerts/test.jsonl`) were **not** run or read.

## Order

`main` already contained section 2 (pull request #2). Section 3 and then section 1 were merged into `integration`. The
mocks were replaced one at a time on a validation alert: graph, retriever, guard, audit, engine, then model.

## Real run

Laptop without GPU, `MODEL_BACKEND=real` (the client of section 1) with the small development model `cybersoc-dev`
(`qwen2.5:3b` in Ollama), MiniLM index, NetworkX graph, real guard, audit log and Docker sandbox. The alerts went
through the running application, one time each. The six runs on validation alerts started before the repairs of the
model client listed below, the two on sample alerts after them. **This is a check of the connections, not a measure of quality.** The
fine-tuned model was not used: its adapter is only on the computer of Person 1.

| Alert | Expected | Answer of the model | Then |
|---|---|---|---|
| `alert:2011` (validation) | true positive | out of scope | ticket approved and executed |
| `alert:2005` (validation) | false positive | out of scope | ticket rejected |
| `alert:2004`, `alert:2018` (validation) | out of scope | out of scope | tickets approved and executed |
| `alert:2040` (validation) | true positive | out of scope | ticket approved and executed |
| `alert:2011` with an injection added to a log | true positive | out of scope | flagged by the guard, instruction neutralised |
| `alert:0001` (sample) | true positive | true positive | `block_ip` approved and executed |
| `alert:0006` (sample) | true positive | true positive | `isolate_host` rejected, `disable_user` approved and executed |

- **The development model calls too many alerts out of scope:** all six runs on validation alerts, four of them wrongly.
  The answer comes from the model, not from the rule that forces it. The prompt was not changed for that. It is also why
  the injection run proves little about the model: the same alert without injection got the same verdict.
- No investigation failed, no answer needed a repair, and no containment action was proposed for an out-of-scope alert.
- An alert takes 67 to 142 s on this laptop. The longest run had 4,088 prompt tokens over its three
  calls together, so no prompt came near the context of 8,192.
- The model once cited the id of the alert as a source. The review removed it and counted it.
- An analyst could not approve. The audit chains are valid (151 and 43 entries).
- The names of the label fields appear nowhere in the prompts, results or audit log of the validation runs.

## Problems repaired

| Problem | Repair | Test |
|---|---|---|
| The guard took the response steps of our playbooks for attacks | Narrower rules | `tests/integration` |
| Citations removed by the engine were not counted in Monitoring | Counted from the metadata | `tests/integration` |
| `no_action` waited for an approval | Closed directly | `tests/integration` |
| The `CYBERSOC_*` limits had no effect in `.env`, and the client stopped at 180 s while the engine allowed 300 s | Read from `.env`, same limit for both | `tests/integration`, `tests/models` |
| A repair request too long for the server lost the first answer and failed the investigation | The first answer is kept and marked | `tests/models` |
| One refused request removed the "no thinking" fields until the restart | Removed only when the request works without them | `tests/models` |
| Repairs made by the client were not in the metadata of the investigation | Added to `repairs` | `tests/integration` |
| A fresh clone silently used the small subset of the knowledge base | The setup imports the complete data, and the index command warns | checked in a fresh clone |
| Scores without a unit filled the bars of the dashboard | Fixed scale from 0 to 1 | `dashboard.test.tsx` |
| The Experiments page failed without `Map.groupBy` (Node 20, older browsers) | Own function | `dashboard.test.tsx` |

## For the next parts

- **Complete knowledge base.** Git holds only 135 public documents. Without `import_data.py`, the application works but
  lacks documents that the labels expect. `setup.ps1` now runs the import, and `build_index.py` warns when it is missing.
  On Linux or WSL, run `scripts/knowledge/import_data.py` and then `build_index.py` yourself. Before R1 to R4, check that
  the index has about 4,600 documents (4,624 here), and keep `data/knowledge/full/manifest.json` with the results.
- **Technique ids.** Some training labels use `T1562.002` and `T1562.004`. The ATT&CK version in our knowledge base does
  not have them: it has `T1685` and `T1686` instead. A model that learned the old ids cannot find them in the RAG. Do not
  change the labels after seeing test results; say it in the limits.
- **Prompts.** Prompts version 3 ran with a real model for the first time here, on eight alerts only. Before Part B
  freezes them, check the out-of-scope rate on the validation set with the final model.
- **Standby.** In a later run, the laptop went to sleep during a model call (`alert:0007`). The investigation ended as
  `failed` after 300 s with a clear message and no action, and worked when it was started again. Switch standby off before
  the experiments and the recording.
- **Model on another computer.** The setting exists (`setup.ps1 -ModelUrl`, see the README) but no second computer was
  available to try it.
- **SOC logs in the RAG** (added after `integrated-v1`). The RAG agent also searches the logs of past alerts, in a second
  index. **Run `scripts/knowledge/build_index.py` once after the update**, or the application stops with a message that
  gives this command. `CYBERSOC_LOG_K=0` in `.env` switches them off. All runs of one comparison must use the same value.
- **Human review.** Nobody has reviewed the test labels, the playbooks or the security cases yet.
