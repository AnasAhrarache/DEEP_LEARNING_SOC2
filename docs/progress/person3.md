# Person 3 progress: platform and security

## Status: complete, pull request open for review (23 December 2026)

- [x] Phase 1: security guard (`cybersoc.security`)
- [x] Phase 2: audit sink (`cybersoc.audit`)
- [x] Phase 3: API, approval and accounts (`cybersoc.api`)
- [x] Phase 4: Docker sandbox for simulated actions (`cybersoc.sandbox`)
- [x] Phase 5: dashboard, seven pages
- [x] Phase 6: security evaluation with a real local model
- [x] Phase 7: tests and documentation

Design, results and limits: `docs/sections/03-platform-security.md`.

## Contract requests

Frozen files were not changed on this branch. Two small problems in the foundation, both now corrected:

1. **Corrected in foundation 2.1.** `scripts/shared/setup_ollama.py` pulled the model, then failed with
   Ollama 0.40: `/api/create` answers 400 to the `modelfile` field. It now does what the workaround did: write a file
   with `FROM qwen2.5:3b` and `PARAMETER num_ctx 8192`, and run `ollama create cybersoc-dev -f <file>`.
2. **Corrected in foundation 2.2.** `basic_model.check_server` reported `cybersoc-dev` as missing, because Ollama lists it
   as `cybersoc-dev:latest`. Both names now count as the same model.

## For the integration

- The guard drops documents whose source is not in `KNOWLEDGE_SOURCES` (contracts 2.1), or is wrong for their kind: see
  the table in `docs/CONTRACTS.md`. The old names (`mitre`, `mitre_cwe`, `internal`, `cisa`) are now refused, and
  `SECURITY_POLICY_PATH` cannot add a source. A wrong name makes retrieval look empty.
- `check_input` refuses only these origins: `user`, `analyst`, `chat`, `question`, `query`. Use `alert` or `log` for
  alert text, so that it is cleaned and never refused.
- `DC-01` is protected, but the sample label of `alert:0005` accepts `isolate_host`. The guard refuses it on purpose.
- With `MODEL_BACKEND=basic` and the mock engine, an investigation reaches the real model and then ends as `failed`: the
  mock engine sends no JSON schema, so the model answers in plain text. A useful answer needs the real engine.
- The tests of `tests/contract` read `.env`. Run them through `scripts/platform/test.ps1`, which sets the mocks.
- The security evaluation uses a simple prompt. Run it again on the full pipeline.

## Needs human

- Review the 40 security cases: nobody has reviewed them yet.
- Review and merge the pull request.
