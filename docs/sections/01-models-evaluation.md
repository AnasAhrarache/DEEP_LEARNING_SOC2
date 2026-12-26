# Section 01: models, fine-tuning and evaluation (Person 1)

This section chooses the language model of the assistant, teaches it our task, and measures it. It also gives the
other sections one client for the model, and one command that runs every experiment of the complete application.

> **State on 25 December 2026:** the code, the dataset and the tests are ready. **No experiment has run yet**, so this
> document gives no result. `results/summary.json` lists every experiment with its state.

## 1. Commands

```bash
# Application environment, without PyTorch
pip install -r requirements/dev.txt -r requirements/models.txt -e .
python -m cybersoc.evaluation.alerts.build        # dataset, always the same with seed 42
python -m cybersoc.evaluation.report              # summary, tables and charts from the raw files

# GPU environment: requirements/models-gpu.txt
python scripts/models/machine_check.py            # proves each point on this card
python scripts/models/train.py qwen               # one QLoRA run; then the same with phi
python experiments/run_gpu.py M1 M2 M3 M4         # any id of section 5
python scripts/models/serve.py --model qwen       # server on http://127.0.0.1:8001/v1
python scripts/models/ask.py                      # one real alert through the server

# After the merge, with every backend set to real in .env
python experiments/run_pipeline.py                # R1 to R4 and A1
```

`kaggle/build.py` makes the private Kaggle kernel for P1 to P3, and its first lines give the commands.

## 2. Choices

| Choice | Why |
|---|---|
| Qwen3-4B, with thinking disabled, and Phi-4-mini-instruct | Two recent open models of about 4 billion parameters. In 4 bits they fit in 8 GB, with room for the documents |
| Transformers with NF4 for the server | The same format as in M1 to M4, so the measured quality is also that of the application. It is slower than vLLM |
| xgrammar in the server | The model can only write what the JSON schema allows. M1 to M4 do **not** use it, because they measure how often a model respects the format alone |
| A client without PyTorch | The application starts on any computer, and any OpenAI-compatible server can replace ours |
| Kaggle T4 for P1 to P3 | The weights of a 4B model in FP16 take about 8 GB alone. The three precisions must run on one card |

**The client** (`cybersoc.models.factory`) checks the answer against the JSON schema, asks once for a repair, removes
thinking blocks, has one time limit for the whole call, and measures the time to first token by streaming.

**The server** has no password. It listens on `127.0.0.1` only, answers one request at a time, and refuses a prompt
that does not fit in its context of 8,192 tokens.

## 3. Dataset

`data/alerts/DATASETS.md` gives the sources, licences, preprocessing and limits.

| Split | Alerts | True positive | False positive | Benign | Out of scope |
|---|---|---|---|---|---|
| Training | 653 | 359 | 113 | 148 | 33 |
| Validation | 55 | 27 | 10 | 13 | 5 |
| Test | 55 | 24 | 12 | 14 | 5 |

A scenario or a public recording belongs to one split only. The labels come from the source dataset or from the
scenario, never from a model of the study. The test labels wait for a human review (`labels_to_review.csv`).

## 4. Fine-tuning

One QLoRA run per model, with `scripts/models/train.py`:

- NF4 weights, LoRA with r = 16, alpha = 32 and dropout 0.05 on all linear layers
- Batch of 1, gradients added over 8 examples, gradient checkpointing, 2 passes over the data
- Learning rate 0.0002 with a cosine schedule, seed 42
- At most 1,024 tokens per example. With the tokenizer of Qwen, 3 of the 653 examples are longer (the longest has
  1,034), and with that of Phi none. For these, the script shortens the longest event texts, never the answer
- The loss counts only the answer, not the prompt

The adapter stays out of Git. `results/raw/train_*.json` keeps its hash, its place, the settings and the loss curve.

## 5. Experiments

Same prompt (`alert-analysis.v2`), same alerts, seed 42 and greedy decoding everywhere. All runs of one comparison use
the same card. `src/cybersoc/evaluation/plan.py` holds the exact settings.

| ID | Compares | Setup |
|---|---|---|
| M1, M2 | Models | Qwen and Phi, base, INT4 |
| M3, M4 | Fine-tuning | The same models with our adapters |
| P1, P2, P3 | Precision | Qwen base in FP16, INT8 and INT4, on one Kaggle T4 |
| K1, K2 | KV cache | On and off, 10 alerts, 64 new tokens |
| S1 | Serving | Transformers and vLLM, batches of 1, 4 and 8, vLLM prefix cache off and on |
| S2 | Attention | Eager, SDPA, and the Flash backend of PyTorch, forced |
| R1 to R4 | Retrieval | None, vector, graph and hybrid, with several agents |
| A1 | Agents | Hybrid retrieval with one agent, against R4 |

- **S1 uses a smaller model**, Qwen3-1.7B in bf16 on both sides. It fits without quantization, so the test compares
  the two engines and not two 4-bit formats.
- **Speed:** one or two answers to warm up, then three passes. K, S1 and S2 force a fixed number of new tokens.
- **Prefix cache:** it is emptied before each pass, then one other alert is answered. A prompt can then reuse the
  common instructions, as in real use, but never its own copy.
- **SDPA** lets PyTorch choose its fastest backend, which may be Flash. The Flash run forces that backend and fails if
  the card does not support it.
- **Raw files:** each answer is saved at once in `results/raw/`, so a stopped run can resume. The runner refuses to
  write to `results/` when any backend is a mock.

### Metrics

| Metric | How it is computed |
|---|---|
| Accuracy | Share of in-scope alerts with the right verdict |
| Precision, recall, macro F1 | Computed for each of the three verdicts, then averaged with equal weights |
| Technique accuracy | On alerts with a labelled technique: the same set of techniques, without the sub-technique. The exact version is also in `summary.json` |
| Valid JSON | Share of first answers that respect the `Analysis` contract, without repair |
| Faithfulness | Share of claims that cite at least one source, cite only existing ids, and hold no value (address, host, file, user, number of two digits or more) missing from the cited events or the header of the alert |
| Hallucination rate | Share of valid answers with an id that does not exist, or a value found nowhere in the alert and its documents |
| Out of scope | Share of out-of-scope alerts recognised, and share of normal alerts wrongly refused |
| Recall@k, MRR | On the documents given to the agents, against `relevant_doc_ids`, with k = 5. Threat intelligence matches are not ranked results, so they are left out |
| SOC action correct | Every proposed action is among the acceptable actions of the label, and there is at least one |
| Tool-call failure rate | Failed tool calls divided by all tool calls |
| Tokens per second | New tokens divided by the whole time of the request, prompt included |

- An invalid answer, a failed investigation, or "out of scope" on a normal alert counts as a wrong verdict.
- Out-of-scope alerts are not in the verdict metrics.
- Each value has a 95% bootstrap interval: the alerts are drawn again 2,000 times. Two runs are compared on the same
  alerts, and `differences.md` calls a difference supported only when its interval does not contain 0.
- The final model is the one with the best macro F1 on the **validation** set (`results/model_choice.json`).

**Check of the metrics:** the 653 expected answers of the training set get a perfect score with this code, and a
hallucination rate of 0. This shows no false alarm on them. It does not show that every hallucination is found.

## 6. Results

Not run yet. The report command writes one table per comparison in `results/tables/` and one chart in
`results/charts/`. This part will be written from those files only.

## 7. LLMOps

`cybersoc.llmops.tracking` records each finished run with MLflow, in local files (`mlruns/`, not in Git): settings,
metrics, raw file, and the versions of the model, adapter, prompt, dataset, libraries and code. A run is recorded once.
If MLflow fails, the run goes to `var/mlflow_fallback.jsonl` and the experiment continues.

## 8. Limits

- The test set has 55 alerts, and several come from the same scenario. Small differences cannot be shown with it, and
  the real uncertainty is larger than the intervals.
- Most alerts are synthetic, and cleaner than real logs. Good scores here do not prove good scores in a real SOC.
- Training and test alerts come from different scenarios but from the same authors, so fine-tuning may also learn a
  writing style.
- Faithfulness and hallucination compare ids and values, not meaning. They miss a wrong conclusion from true facts, a
  number written as a word, or a wrong name without a special form. A correct sum that is not in the logs counts as an
  error.
- P1 to P3 run on another card than M1 to M4, so their times must not be compared with each other.
- S1 measures a smaller model than the one of the application.

## 9. Questions the professor may ask

**1. Why fine-tune when you already have RAG?**
They solve different problems. RAG brings knowledge that changes, such as techniques, vulnerabilities and playbooks,
and gives a source for each fact. Fine-tuning teaches a behaviour: the output format, the short style, citing event ids,
and saying "out of scope". We never use fine-tuning to store facts, because they would get old and have no source.

**2. What do `temperature` and `top_p` do, and why is the temperature 0?**
The model gives a probability to each possible next token. The temperature divides the scores before that step: below 1
the likely tokens win more often, above 1 the choice is more varied. `top_p` keeps only the smallest group of tokens
whose probabilities add up to p. At temperature 0 the model always takes the most likely token, so `top_p` has no
effect. We want the same answer for the same alert, and a fair comparison.

**3. What is QLoRA?**
The weights of the model are stored in 4 bits and frozen. We train only two small matrices beside each linear layer.
This is why a model of 4 billion parameters can be trained on a card with 8 GB.

**4. What do FP16, INT8 and INT4 change?**
They are 16, 8 and 4 bits per weight, so about 8, 4 and 2 GB for a 4B model. Fewer bits need less memory but round the
weights, which can cost quality. INT8 is not always faster, because the values are converted during the computation.
Experiments P1 to P3 measure the real effect.

**5. What does the KV cache do?**
To write a token, the model needs the keys and values of all the tokens before it. With the cache they are kept.
Without it, they are computed again for each new token. The cache costs memory that grows with the length of the text.

**6. Why can vLLM be faster than Transformers?**
It groups the requests token by token (continuous batching), stores the KV cache in small pages without waste, and can
reuse the cache of a common beginning. The gain is expected mostly with several requests. S1 measures it.

**7. How do you know that the test is fair?**
No scenario is shared between splits, and an automatic check compares the texts. The labels do not come from a tested
model. We choose the model on the validation set. We give intervals, and we do not call a difference real if they do
not support it.

**8. How do you detect hallucinations, and what do you miss?**
We check that each cited id exists and that each precise value of the answer is in the evidence. This is automatic and
always gives the same result. It does not understand meaning, so a wrong interpretation of true facts is not found.
Verdict accuracy covers a part of these errors.
