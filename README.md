# CyberSOC AI

A SOC analyst assistant built as a student project. Three sections — models/evaluation, knowledge/agents, platform/security — share a common foundation.

## Quick start

```bash
git clone https://github.com/AnasAhrarache/DEEP_LEARNING_SOC2.git cybersoc
cd cybersoc
pip install -r requirements/dev.txt
pytest -m "not gpu and not neo4j and not llm and not docker"
```

## Structure

```
src/cybersoc/shared/   ← contracts, ports, factory, mocks (frozen)
data/samples/          ← 11 sample alerts, labels, knowledge, results
tests/contract/        ← conformance tests (run on mock + real)
requirements/          ← base, dev, models, knowledge, platform
scripts/shared/        ← Ollama setup, secrets check, ownership check
docs/                  ← CONTRACTS.md, section docs, progress files
```

## Sections

| Branch | Person | Work |
|---|---|---|
| `person1/models-evaluation` | Person 1 | Model selection, fine-tuning, evaluation |
| `person2/knowledge-agents` | Person 2 | RAG, graph, multi-agent engine |
| `person3/platform-security` | Person 3 | API, security guard, audit, frontend |

## Pipeline steps

ingest → preprocess → embed → store → retrieve → generate → review

## Configuration

Copy `.env.example` to `.env`. All backends default to `mock`.  
Set `MODEL_BACKEND=basic` and run `python scripts/shared/setup_ollama.py` to use Ollama.

See `docs/CONTRACTS.md` for the full interface specification.
