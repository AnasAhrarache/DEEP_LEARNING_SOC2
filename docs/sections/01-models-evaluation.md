# Section 01: models, fine-tuning and evaluation (Person 1)

This section chooses the language model of the assistant, teaches it our task, and measures it. It also gives the
other sections one client for the model, and one command that runs every experiment of the complete application.

> **State on 27 December 2026:** all 26 experiments have real results. P1 to P3 ran on a Tesla T4 on Kaggle, and all the
> others on an RTX 5060 with 8 GB, including R1 to R4 and A1 on the complete application. `results/summary.json` lists
> every experiment with its state.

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

# Complete application, with every backend set to real in .env
python experiments/run_pipeline.py                # R1 to R4 and A1
```

`kaggle/build.py` makes the private Kaggle kernel for P1 to P3, or the same thing as a Colab notebook. Its first lines
give the commands.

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

**The server** has no password. It listens on `127.0.0.1` unless `--host` says otherwise (only on a trusted private
network, see the README), answers one request at a time, and refuses a prompt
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
- At most 1,024 tokens per example. For a longer one, the script shortens the event texts, never the answer, and leaves
  the example out if it still does not fit. Qwen was trained on 648 of the 653 examples (5 left out), Phi on all 653
- The loss counts only the answer, not the prompt

| Run | Steps | Time | Peak GPU memory | Loss, first and last value |
|---|---|---|---|---|
| Qwen3-4B | 162 | 20 min | 3,317 MB | 1.50, then 0.017 |
| Phi-4-mini | 164 | 15 min | 3,404 MB | 0.99, then 0.013 |

The loss is almost flat from step 90. A value this low on the training data also means that the models know these
examples nearly by heart, so only the validation and test scores say something about quality.

The adapters are not in Git. They are in the release
[`adapters-v1`](https://github.com/AnasAhrarache/DEEP_LEARNING_SOC2/releases/tag/adapters-v1): unzip one into
`~/cybersoc-adapters/`, then start the server with `--fine-tuned`. The base model comes from Hugging Face.
`results/raw/train_*.json` keeps the hash of each adapter, the settings and the loss curve.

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
| Hallucination rate | Share of valid answers with a source id that does not exist, or a value found nowhere in the alert and its documents. The id of the alert itself exists. Technique ids are not checked here |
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

The report command writes one table per comparison in `results/tables/`, with all metrics and intervals, and one chart
in `results/charts/`. The numbers below come from these files.

### Models and fine-tuning (55 test alerts, INT4)

| ID | Model | Accuracy | Macro F1 | Technique accuracy | Valid JSON | Hallucination rate | Tokens/s | Peak memory |
|---|---|---|---|---|---|---|---|---|
| M1 | Qwen3-4B, base | 0.52 | 0.36 [0.23, 0.50] | 0.04 | 0.96 | 0.00 | 24.3 | 2,830 MB |
| M2 | Phi-4-mini, base | 0.46 | 0.37 [0.25, 0.48] | 0.00 | 1.00 | 0.02 | 34.6 | 3,040 MB |
| M3 | Qwen3-4B, fine-tuned | 0.90 | 0.89 [0.77, 0.97] | 0.38 | 1.00 | 0.00 | 12.7 | 2,983 MB |
| M4 | Phi-4-mini, fine-tuned | 0.86 | 0.84 [0.70, 0.94] | 0.42 | 1.00 | 0.00 | 21.9 | 3,139 MB |

- **Fine-tuning helps both models.** Macro F1 rises by 0.53 for Qwen [0.37, 0.67] and by 0.47 for Phi [0.32, 0.62].
- **Neither model is shown to be better than the other**, before or after fine-tuning. The intervals contain 0.
- **Final model: M3, fine-tuned Qwen.** It has the best macro F1 on the validation set, 0.87 against 0.83 for M4. That
  difference is not supported either, so M4 is a reasonable choice when speed matters more.
- **The base models see attacks nearly everywhere.** M1 calls 19 of the 26 harmless alerts harmful. After fine-tuning,
  no attack of the test set is missed, and all the wrong verdicts are on false positives and benign alerts.
- **Techniques stay weak.** For 4 test alerts the technique does not exist in the training set, and both fine-tuned
  models get all 4 wrong. RAG could bring this knowledge, but R1 to R4 below show that it does not in our application.
- **The adapter costs speed**, about half of it for Qwen, because it stays separate from the 4-bit weights. Answers are
  shorter after fine-tuning, so the time per alert does not rise: 10.7 s for M3 against 11.5 s for M1.
- **Valid JSON:** the 2 invalid answers of M1 have a backslash or a quotation mark that is not escaped.

### Precision of the weights (base Qwen, one Tesla T4)

| ID | Weights | Accuracy | Macro F1 | Valid JSON | Tokens/s | Peak memory |
|---|---|---|---|---|---|---|
| P1 | FP16 | 0.54 | 0.36 [0.24, 0.50] | 1.00 | 16.0 | 8,128 MB |
| P2 | INT8 | 0.56 | 0.40 [0.25, 0.56] | 1.00 | 5.3 | 4,672 MB |
| P3 | INT4 (NF4) | 0.52 | 0.36 [0.23, 0.50] | 0.96 | 13.2 | 3,014 MB |

- **No quality difference is supported** between the three. With 55 alerts, a small loss could stay hidden.
- **INT4 needs 63% less memory than FP16** and is 17% slower. It leaves the most room for the documents on a card
  with 8 GB, so the application uses it.
- **INT8 is the slowest**, 3 times slower than FP16, because bitsandbytes converts the values at each step.
- **Repeat:** P1 and P3 also ran on a T4 of Google Colab with newer libraries (`results/repeat_colab/`). The accuracy
  and macro F1 are the same, and 47 and 53 of the 55 answers are identical word for word. The speeds differ by up to 9%.
  The table uses the Kaggle runs only, because the three ran there on one machine with the same libraries.

### Speed

| Comparison | Result |
|---|---|
| KV cache (K1, K2) | 24.0 tokens/s with it, 4.9 without: 4.9 times faster, for 113 MB more memory. The first token takes the same time |
| Attention (S2) | SDPA 41.4 tokens/s, forced Flash 40.5, eager 35.1. SDPA is 18% faster than eager. SDPA and Flash are close |
| Serving (S1) | vLLM gives 102, 331 and 536 tokens/s with batches of 1, 4 and 8, against 41, 138 and 244 for Transformers |
| Prefix cache (S1) | It adds 2%, 9% and 17% to vLLM with batches of 1, 4 and 8 |

vLLM is 2.2 to 2.5 times faster on the small model of S1. Its memory is not in the table, because it reserves a fixed
share of the card in advance.

### The complete application (55 test alerts, fine-tuned Qwen, INT4)

Every backend was real, on one card, with the same model, alerts, prompts and seed. No investigation failed.
`results/knowledge_manifest.json` gives the versions of the ATT&CK, CWE and CVE data.

| ID | Setup | Accuracy | Macro F1 | Technique accuracy | Recall@5 | SOC action correct | Time per alert |
|---|---|---|---|---|---|---|---|
| R1 | No retrieval, several agents | 0.84 | 0.80 [0.66, 0.91] | 0.42 | - | 0.84 | 22.2 s |
| R2 | Vector, several agents | 0.84 | 0.81 [0.66, 0.92] | 0.13 | 0.30 | 0.75 | 26.4 s |
| R3 | Graph, several agents | 0.82 | 0.78 [0.64, 0.89] | 0.29 | 0.19 | 0.80 | 24.6 s |
| R4 | Hybrid, several agents | 0.82 | 0.78 [0.64, 0.89] | 0.17 | 0.42 | 0.75 | 25.9 s |
| A1 | Hybrid, one agent | 0.72 | 0.66 [0.50, 0.80] | 0.13 | 0.26 | 0.62 | 17.7 s |

| Out of scope | R1 | R2 | R3 | R4 | A1 |
|---|---|---|---|---|---|
| Normal alerts wrongly called out of scope, of 50 | 0 | 0 | 0 | 0 | 0 |
| Out-of-scope alerts recognised, of 5 | 2 | 1 | 2 | 1 | 1 |

- **Retrieval did not improve the verdicts.** No difference of accuracy or macro F1 between R1 and R2, R3 or R4 is
  supported.
- **Vector retrieval made the techniques worse**, by 0.29 [0.13, 0.48], and the proposed actions by 0.09 [0.02, 0.16].
  Hybrid retrieval lowers the actions by the same amount. Its loss on techniques, 0.25, has an interval that touches 0.
  Our explanation, which we did not test: the model was trained without documents, and it now copies ids from the
  documents it receives, which are often not the right ones.
- **Hybrid retrieval finds more of the right documents** than vector retrieval: recall@5 rises by 0.13 [0.04, 0.23] and
  MRR by 0.20 [0.09, 0.32]. It still misses more than half of them, and the better documents do not give better
  answers.
- **Several agents propose better actions than one**, by 0.13 [0.04, 0.22], for 8 more seconds per alert. The gain in
  macro F1, 0.12, is not supported. The single agent calls 12 harmless alerts attacks, against 4 for R4.
- **No attack was missed** in the five runs. All the wrong verdicts are on false positives and benign alerts.
- **Out-of-scope alerts are poorly recognised.** The model gives a verdict to most of them.
- **Faithfulness is 1.00 and the hallucination rate is 0.00 in the five runs, but the application helps.** Its review step
  removes a citation or a technique id that is not valid before the answer is saved. Over the 55 alerts it removed 1, 6,
  1, 0 and 1 citations and 2, 4, 1, 10 and 6 technique ids for R1, R2, R3, R4 and A1. These two scores describe the
  application, not the model alone, and must not be compared with M1 to M4.
- **M3 alone has 0.90 of accuracy**, more than the application. The prompts differ, so this is not one of our
  comparisons. The prompt of M3 is the one used for training.

**Choices made before the test.** On the validation set, R4 wrongly called 0 of 50 normal alerts out of scope, and
recognised 1 of 5. We tried clearer prompts (version 4), also on validation only. They were not better, so the prompts
did not change (`results/prompt_check/`). Then the code, prompts and settings were frozen in commit `6971f97`, and
nothing was tuned after the test. Only two columns were added to the tables, to show the out-of-scope rates.

### Check of the machine

`scripts/models/machine_check.py` passes its six points: the card is supported by PyTorch, NF4 and INT8 load and answer,
the three attention modes work, five QLoRA steps run on Qwen3-4B, and vLLM answers a real alert. The server of the
application, with the fine-tuned Qwen, also gave a valid answer to a validation alert, without repair.

### Two corrections made after a first look at results

1. **Prompt.** The first version did not name the key `text` of a claim, so nearly every answer of M1 and M2 broke the
   contract. Version 2 names it. We checked it on the validation set, before any complete training, and ran M1 and M2
   again. The first runs are kept in `results/prompt_v1/` and are not in the tables.
2. **Hallucination rate.** The metric first counted the id of the alert itself as invented. This gave 0.57 to M1, and
   all 30 answers concerned had this cause only. The corrected value is 0.00. No raw answer was changed.

## 7. LLMOps

`cybersoc.llmops.tracking` records each finished run with MLflow, in local files (`mlruns/`, not in Git): settings,
metrics, raw file, and the versions of the model, adapter, prompt, dataset, libraries and code. A run is recorded once.
If MLflow fails, the run goes to `var/mlflow_fallback.jsonl` and the experiment continues.

## 8. Limits

- The test set has 55 alerts, and several come from the same scenario. Small differences cannot be shown with it, and
  the real uncertainty is larger than the intervals.
- Most alerts are synthetic, and cleaner than real logs. Good scores here do not prove good scores in a real SOC.
- Training and test alerts come from different scenarios but from the same authors, so fine-tuning may also learn a
  writing style. The large gain of M3 and M4 must be read with this in mind: it is a gain on alerts written like ours.
- The 55 test alerts come from only 36 scenarios or recordings. All 10 alerts from public recordings are attacks, so
  M3 and M4 being right on all of them does not show that they can tell attacks from normal activity on real logs.
- The hallucination rate does not check technique ids. The fine-tuned Phi wrote `T1210.005`, which does not exist.
- With only 5 out-of-scope test alerts, that score says very little.
- R1 to R4, A1 and the security cases ran **without** the SOC logs added to the RAG by pull request #5, which came after
  the start of these runs. The effect of these logs is not measured.
- The labels were not reviewed by a person of the team, so a few of them may be wrong.
- The model was trained without retrieved documents. The result of R1 to R4 is about this model, not about RAG in general.
- The quality of the written answers was not scored by a person.
- Faithfulness and hallucination compare ids and values, not meaning. They miss a wrong conclusion from true facts, a
  number written as a word, or a wrong name without a special form. A correct sum that is not in the logs counts as an
  error.
- P1 to P3 run on another card than M1 to M4, so their times must not be compared with each other.
- S1 measures a smaller model than the one of the application.

## 9. Questions the professor may ask

**1. Why fine-tune when you already have RAG?**
They solve different problems. RAG brings knowledge that changes, such as techniques, vulnerabilities and playbooks,
and gives a source for each fact. In our tests it did not improve the verdicts (R1 to R4), and we say so. Fine-tuning teaches a behaviour: the output format, the short style, citing event ids,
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
In P1 to P3, INT4 used 63% less memory than FP16 without a supported loss of quality, and INT8 was the slowest.

**5. What does the KV cache do?**
To write a token, the model needs the keys and values of all the tokens before it. With the cache they are kept.
Without it, they are computed again for each new token. In our test it makes the model 4.9 times faster. The cache costs memory that grows with the length of the text.

**6. Why can vLLM be faster than Transformers?**
It groups the requests token by token (continuous batching), stores the KV cache in small pages without waste, and can
reuse the cache of a common beginning. In S1 it was 2.5 times faster with one request and 2.2 times with a batch of 8.

**7. How do you know that the test is fair?**
No scenario is shared between splits, and an automatic check compares the texts. The labels do not come from a tested
model. We choose the model on the validation set. We give intervals, and we do not call a difference real if they do
not support it.

**8. How do you detect hallucinations, and what do you miss?**
We check that each cited id exists and that each precise value of the answer is in the evidence. This is automatic and
always gives the same result. It does not understand meaning, so a wrong interpretation of true facts is not found.
Verdict accuracy covers a part of these errors.
