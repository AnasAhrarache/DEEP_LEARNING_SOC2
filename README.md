# CyberSOC AI

A SOC analyst assistant built as a student project. Three sections — models/evaluation, knowledge/agents, platform/security — share a common foundation.

## Quick start

On Windows, with Python 3.11 or later, Node 20, Docker Desktop (for the sandbox) and [Ollama](https://ollama.com):

```powershell
git clone https://github.com/AnasAhrarache/DEEP_LEARNING_SOC2.git cybersoc
cd cybersoc
.\setup.ps1                                     # packages, .env, knowledge index, dashboard, accounts, sandbox image
.\.venv\Scripts\python scripts\shared\setup_ollama.py   # once: the small development model, about 2 GB
.\start.ps1                                     # http://127.0.0.1:8000, passwords in var\demo_accounts.json
.\stop.ps1
.\test.ps1                                      # every check; -SkipDocker without Docker Desktop
```

**Model server on another computer.** `.\setup.ps1 -ModelUrl http://192.168.1.20:8001/v1 -ModelName cybersoc-qwen-ft`
writes both values in `.env`; then restart. On the other computer, start `scripts/models/serve.py` with `--host` and its
private address. The server has **no password** and the prompts are **not encrypted**: do this only on a private network
that you trust, never on public Wi-Fi or with a port opened to the internet, and allow only your own computer in the
firewall.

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

`setup.ps1` creates `.env` with every backend real, the validation alerts and the real results. In `.env.example`, all
backends are `mock`: this needs no model and is enough for the tests. `docs/INTEGRATION.md` describes the merged application.

See `docs/CONTRACTS.md` for the full interface specification.
