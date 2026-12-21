# Section 03 — Platform & Security (Person 3)

## Scope

- REST API (FastAPI) exposing investigations and approvals
- Security guard: input sanitisation, context filtering, action policy
- Audit log: tamper-evident, append-only
- Sandbox: controlled execution environment for simulated actions
- Frontend: minimal dashboard (alerts list, investigation detail, approval)
- Security evaluation: prompt injection resistance, action policy correctness

## Paths owned

- `src/cybersoc/api/` — FastAPI app, routers, schemas
- `src/cybersoc/security/` — security guard implementation
- `src/cybersoc/audit/` — audit sink implementation
- `src/cybersoc/sandbox/` — simulated action executor
- `frontend/` — web frontend
- `sandbox/` — sandbox configuration
- `evaluation/security/` — security evaluation scripts and results
- `tests/platform/` — API, guard, audit and frontend tests
- `scripts/platform/` — platform startup and evaluation scripts
- `requirements/platform.txt`, `docker-compose.platform.yml`

## Factory paths

```python
# TARGETS["guard"]["real"] = "cybersoc.security.factory:create_guard"
def create_guard(settings: Settings) -> SecurityGuard: ...

# TARGETS["audit"]["real"] = "cybersoc.audit.factory:create_audit_sink"
def create_audit_sink(settings: Settings) -> AuditSink: ...
```

## Test conditions (CI)

- Temporary `database_path`
- Guard source allow-list accepts sources from `data/samples/`
- No network, no GPU required

## Progress

See `docs/progress/person3.md`.
