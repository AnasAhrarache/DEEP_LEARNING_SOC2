# Section 01 — Models & Evaluation (Person 1)

## Scope

- Model selection: Qwen3-4B vs Phi-4-mini on the SOC triage task
- Fine-tuning experiments (LoRA/QLoRA on GPU)
- Evaluation: accuracy, F1, latency, token efficiency
- KV-cache and precision experiments
- LLMOps: tracking runs with MLflow

## Paths owned

- `src/cybersoc/models/` — model client, fine-tuning, LLMOps utilities
- `src/cybersoc/evaluation/` — metrics, evaluation runner
- `src/cybersoc/llmops/` — experiment tracking
- `experiments/` — experiment configs and raw outputs
- `kaggle/` — Kaggle notebook exports
- `data/alerts/` — additional alert data for training/evaluation
- `results/` — final `results_summary.json` (populated by scripts)
- `tests/models/` — unit and integration tests
- `scripts/models/` — training, evaluation and results scripts
- `requirements/models.txt`, `requirements/models-gpu.txt`

## Factory path

```python
# TARGETS["model"]["real"] = "cybersoc.models.factory:create_model_client"
def create_model_client(settings: Settings) -> ModelClient: ...
```

## Progress

See `docs/progress/person1.md`.
