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

Frozen files were not changed. Two small problems in the foundation:

1. `scripts/shared/setup_ollama.py` pulls the model, then fails with Ollama 0.40: `/api/create` answers 400 to the
   `modelfile` field. Workaround: write a file with `FROM qwen2.5:3b` and `PARAMETER num_ctx 8192`, then run
   `ollama create cybersoc-dev -f <file>`.
2. `basic_model.check_server` compares `cybersoc-dev` with `cybersoc-dev:latest`, so by its code it reports the
   model as missing. Generation works.

## For the integration

- The guard drops documents from unknown sources. Accepted names: `mitre`, `mitre_attack`, `mitre_cwe`, `cwe`, `nvd`,
  `cisa`, `cisa_kev`, `internal`, `graph`, `log`. Playbooks must come from `internal`. If the knowledge base uses other
  names, add them with `SECURITY_POLICY_PATH`, otherwise retrieval looks empty.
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
