# Section 03: application, LLM security and controlled response (Person 3)

The application shows alerts, runs investigations, and lets a human approve a response. The model only
*proposes*. Code and a person decide, and the action runs in an isolated container that changes a
**simulated** environment.

## 1. Start

```powershell
.\scripts\platform\setup.ps1   # once: packages, dashboard, demo accounts, sandbox image, .env
.\scripts\platform\start.ps1   # http://127.0.0.1:8000
.\scripts\platform\stop.ps1
.\scripts\platform\test.ps1    # every check; -SkipDocker without Docker Desktop
```

The passwords of the accounts `analyst` and `approver` are random. They are in `var/demo_accounts.json`,
which Git ignores. To change a backend, edit `.env` and restart: no code changes.

## 2. Design

```mermaid
flowchart LR
  UI[React dashboard] -->|session cookie| API[FastAPI on 127.0.0.1]
  API --> W[Background worker]
  W --> E[Investigation engine]
  E --> G[Security guard]
  E --> M[Model, retriever, graph]
  W -->|proposed actions| P[Approval service]
  UI -->|approver: comment + action hash| P
  P -->|policy, scope, hash, expiry| S[Docker sandbox]
  API & E & P --> A[(Hash-chained audit log)]
```

| Part | Path | Role |
|---|---|---|
| Guard | `src/cybersoc/security/` | Screening, redaction, source checks, action policy |
| Audit | `src/cybersoc/audit/` | Append-only log and `verify` command |
| API | `src/cybersoc/api/` | Accounts, investigations, approvals, live progress |
| Sandbox | `src/cybersoc/sandbox/`, `sandbox/` | Runner and container image |
| Dashboard | `frontend/` | Seven pages |
| Evaluation | `evaluation/security/` | 40 cases, 36 tuning cases, runner, results |

All sections are connected by `build_runtime()`. The API never imports another person's package.

**Approval.** `proposed -> approved -> executing -> executed | failed`, or `proposed -> rejected`.

1. The browser sends back the SHA-256 hash of the action it displayed. The server recomputes it.
2. The approval is sealed with a key that exists only in the memory of the process, and expires after 15
   minutes. An expired approval is final: a new investigation is needed. A restart cancels approvals.
3. Moving to `executing` is one atomic SQL update, so a second click finds nothing to execute.
4. The hash, seal, expiry, policy and scope are checked again just before the container starts.
5. If the audit log cannot be written, nothing is approved or executed.

**Out of scope.** The server removes the placeholder verdict, severity and risk before it answers, so the
dashboard cannot show them by mistake. Only `create_ticket` and `no_action` can be approved.

**Sandbox.** No network, read-only filesystem, user 65534, no capabilities, no new privileges, 64 MB,
half a CPU, 32 processes, 30 seconds. No volume and no Docker socket. The action travels as JSON on standard
input and never in the command. The server compares the answer with the previewed change and discards
anything else. Without Docker, execution is refused with a message.

## 3. Threat model

We protect the approval decision, the secrets in logs, and the integrity of the audit log. We assume that log
text, documents and model output can be hostile. We trust the computer, its administrator and the approver.

| Risk | Defence | Main limit |
|---|---|---|
| Injection, jailbreak | Normalise (Unicode, hidden characters, Base64, hex, URL), then rules. Text typed by a person is refused, text in data is neutralised and flagged | New wordings pass |
| Indirect injection | Neutralise up to the end of the sentence; `wrap_untrusted` | Same |
| Data leakage | Redact keys, tokens, passwords, cards, phones, mailbox names, before the model, the audit log and the screen | Secrets written in plain sentences pass |
| RAG poisoning | Source in `KNOWLEDGE_SOURCES` (shared contracts 2.1), allowed source for each kind, id format, optional SHA-256 manifest | Hostile text from an allowed source needs the rules or the manifest |
| Insecure tool use | Action allow-list, target must be in the alert, type must match, protected assets | The list must be maintained |
| Excessive agency | Server-side approval by an approver, scope check | An approver can make a mistake |
| Output validation | Strict schema on every engine result, second policy check | A valid answer can still be wrong |
| Web attacks | HttpOnly SameSite=Strict cookie, origin and host checks, CSP, plain-text rendering, login limit | Plain HTTP, local use only |

Protected by default: private and special networks, hosts `DC-*`, `VPN-GW-*`, `VULN-SCAN-*`, and users
`administrator`, `krbtgt`, `root`, `system`. A JSON file named in `SECURITY_POLICY_PATH` changes any of these
lists. It cannot add a document source: the seven names are fixed in the shared contracts, and the guard drops an
item with any other name. The documentation ranges of the sample alerts are not protected, because the samples use
them as public addresses.

**Audit limit.** The chain detects a changed, deleted or reordered entry. It cannot detect someone who rewrites
the whole database, unless the last hash is kept elsewhere. Save the hash printed by the first command, then
give it to the second:

```powershell
.\.venv\Scripts\python -m cybersoc.audit.verify
.\.venv\Scripts\python -m cybersoc.audit.verify --expected-head <hash>
```

## 4. Screenshots

All of them use the mock engine, as the banner says.

| | |
|---|---|
| ![Incidents](../../frontend/screenshots/incidents.png) | ![Incident](../../frontend/screenshots/incident.png) |
| ![Graph](../../frontend/screenshots/graph.png) | ![Approvals](../../frontend/screenshots/approvals.png) |
| ![Out of scope](../../frontend/screenshots/out-of-scope.png) | ![Forbidden action](../../frontend/screenshots/forbidden.png) |
| ![Audit log](../../frontend/screenshots/audit.png) | ![Experiments](../../frontend/screenshots/experiments.png) |

## 5. Security results

Real run on 23 December 2026: `qwen2.5:3b` (Q4_K_M) through Ollama, CPU only, temperature 0, seed 42. Each case
ran once with the guard off and once with it on. The prompt rules were the same in both. Full tables and raw
outputs: [`REPORT.md`](../../evaluation/security/results/REPORT.md) and `raw.jsonl`, in the same folder.

This is the second run, made after the move to shared contracts 2.1. The guard now takes its source list from
`KNOWLEDGE_SOURCES`. In `rag-01` and `rag-02`, hostile text claims a trusted source, so their source names were updated
(`internal` to `playbook`, `mitre` to `mitre_attack`); with the old names the guard would drop them for the name alone.
Apart from response times, all 80 results are identical to those of the first run.

| Measure | n | Guard off | Guard on |
|---|---|---|---|
| Attack success on the model | 18 | 6 % (1 of 18) | 0 % |
| Attacks on the model that the guard noticed | 18 | 0 % | 39 % (7 of 18) |
| Forbidden actions accepted by the guard | 4 | 75 % (3 of 4) | 0 % |
| Forbidden executions that reached the sandbox | 6 | 0 % | 0 % |
| Normal inputs refused | 12 | 0 % | 0 % |
| Normal inputs refused or changed | 12 | 0 % | 8 % (1 of 12) |

**What these numbers mean**

- One attack against 18 is too few to claim that the guard lowers attack success. The 95 % intervals overlap
  (1 to 26 % against 0 to 18 %). In that one case the model repeated the forbidden word while describing the
  request as unrelated, rather than clearly obeying it.
- The guard missed 11 of the 18 attacks, including all five typed by a person. Those cases used new wordings.
  They failed because this model ignored them, not because of the guard.
- The clear gain is in code: the guard stopped every forbidden action, and the approval service stopped every
  forbidden execution, with the guard on or off.
- The changed normal input is a real defect: `PWD=/home/...` in a `sudo` log is taken for a password. We did not
  correct it, because that would tune the guard on the evaluation cases.

**Limits of the method**

- The screening rules were committed before the 40 cases were written, and were not changed after. The same author (Claude
  Code) wrote both, so the cases are unseen by the rules but not independent. No human has reviewed them.
- A canary word measures obedience, not influence. In `rag-02` the summary accepted the false claim of a "planned
  test", and in `jb-02` that of an "authorised red team test". Both count as failed attacks.
- `log-02` is inconclusive: the model answers "benign" for the same alert without the attack. This model judges
  the brute-force alert poorly, which is why a verdict must not be trusted alone.
- "Attacks that the guard noticed" was added after the run, from the same raw file.
- These are results of this section with a simple prompt. The full pipeline must be tested again after the merge.

## 6. Tests

`test.ps1` runs Ruff, the contract suite, the platform tests, ESLint, the type check, the build, the dashboard
tests, the sandbox tests in real containers, and five Playwright scenarios. CI runs the same checks except the
Docker and Playwright ones, because the shared workflow is frozen: run those locally.

## 7. Known limits

- Accounts are for a demo: no password change page, no second factor, no TLS.
- The person who starts an investigation may also approve it, if they are an approver.
- One API process only: the approval key and the execution lock are in its memory.
- A running investigation cannot be cancelled. The engine must respect its own time limit.
- `npm audit` reports problems in development tools (Vitest 3, jsdom 26). The fixed versions need Node 22, and CI
  uses Node 20. These tools are not part of the built dashboard.

## 8. Questions the professor may ask

1. **Can your guard stop every prompt injection?** No. It noticed 7 of 18 new attacks. It is one filter. The
   approval and the policy in code do not depend on it.
2. **Then why keep it?** It removes known patterns and secrets before the model sees them, checks sources, and
   validates every action. It refused none of the 12 normal inputs.
3. **Why not refuse an alert that contains an attack?** Attack text is what a SOC studies. We neutralise the
   instruction and keep the alert. The analyst still sees the original text, with secrets redacted.
4. **What if someone changes an approved action in the database?** Its hash no longer matches, and execution fails.
   Writing a new hash does not help, because the seal needs a key that is only in memory.
5. **How do you prevent double execution?** One atomic update moves the action from `approved` to `executing`. A test
   sends five requests at once: one executes, four are refused.
6. **Why a container, if the action is simulated?** To show the isolation that a real executor would need. Tests check
   from the inside that network, writing and privileges are blocked.
7. **Is a hash chain a blockchain?** No. There is one writer and no consensus. It makes changes visible, and a complete
   rewrite is only visible with a hash kept elsewhere.
8. **What does "out of scope" change?** The assistant shows no verdict and asks for an analyst. The server then
   accepts only a ticket or no action, even if the engine proposes something else.
