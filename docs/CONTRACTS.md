# Contracts — CyberSOC AI

This document explains every shared interface. Read it before you write any code.

## Three rules for everyone

**Out of scope:** When an alert has insufficient evidence for a verdict, `out_of_scope` is set to `True`. In that case the convention is `verdict="benign"` and `severity="low"`. Every consumer — metrics, risk score, dashboard, approval gate — **must check `out_of_scope` first** and never treat that verdict as a real true/false positive.

**Playbooks:** Only the seven playbook IDs in `PLAYBOOK_IDS` exist. Always write them as `playbook:<id>`. Do not invent new playbook IDs.

```python
PLAYBOOK_IDS = ("incident_response", "phishing", "soc_playbook", "endpoint_alerts",
                "brute_force", "lateral_movement", "exfiltration")
```

**Knowledge sources (since version 2.1):** `RetrievedItem.source` must be one of the seven names in `KNOWLEDGE_SOURCES`. The security guard drops an item with any other source, so a wrong name makes retrieval look empty.

```python
KNOWLEDGE_SOURCES = ("mitre_attack", "cwe", "cisa_kev", "nvd", "playbook", "threat_intel", "alert_log")
```

| Kind | Allowed source | Content |
|---|---|---|
| `attack` | `mitre_attack` | MITRE ATT&CK techniques, tactics, groups, software, mitigations |
| `cwe` | `cwe` | MITRE CWE weaknesses |
| `cve` | `nvd` or `cisa_kev` | CVE records: `nvd` for the NVD description, `cisa_kev` for the Known Exploited Vulnerabilities catalogue |
| `playbook` | `playbook` | The seven internal playbooks |
| `threat_intel` | `threat_intel` | Threat actor and campaign profiles |
| `log` | `alert_log` | Events and past alerts |
| `graph` | any of the seven | A fact read from the graph keeps the source of the data it comes from |

`Alert.source` is a different field: it names the tool that raised the alert and stays free text.

**Analyst question (since version 2.2):** `InvestigationConfig.question` is optional, `None` by default, and limited to 1,000 characters. A person typed it, so it is **untrusted**: pass it through `guard.check_input(question, origin="question")`, stop if the result is not allowed, and put the returned text in the prompt only through `wrap_untrusted`. It never changes the verdict on the alert.

## ID formats

| Object | Format | Example |
|---|---|---|
| Alert | `alert:<4-digit number>` | `alert:0001` |
| Event | `evt:<alert number>-<n>` | `evt:0001-1` |
| Entity | `<type>:<value>` | `host:WS-014`, `ip:198.51.100.42` |
| MITRE ATT&CK | `attack:<technique id>` | `attack:T1110` |
| CVE | `cve:<CVE-id>` | `cve:CVE-2017-0144` |
| CWE | `cwe:<CWE-id>` | `cwe:CWE-78` |
| Playbook | `playbook:<id>` | `playbook:brute_force` |
| Threat intel | `threat_intel:<name>` | `threat_intel:apt29` |
| Investigation | `inv:<alert number>-<hex>` | `inv:0001-a3f9b2` |
| Action | `act:<n>` | `act:1` |

## Ports

### ModelClient (Person 1)

```python
def generate(messages, *, json_schema=None, max_tokens=512, temperature=0, seed=42) -> ModelResponse
```

Returns a `ModelResponse`. Always uses `SOC_RULES` as the system message. Logs and documents go through `wrap_untrusted` before being added to the user message.

**Test condition:** a fake OpenAI-compatible server started by the test on `127.0.0.1`.

### Retriever (Person 2)

```python
def retrieve(query, *, alert=None, mode=RetrievalMode.HYBRID, k=5) -> list[RetrievedItem]
```

`RetrievalMode.NONE` always returns `[]`. Results are ordered by score descending. At most `k` items are returned.

**Test condition:** `embedding_model="test-hash"` (deterministic hash-based embedder, no network), temporary `chroma_path`. The factory builds its index from `data/samples/knowledge.jsonl` when no index exists.

### GraphStore (Person 2)

```python
def add_alert(alert) -> None
def neighbors(node_id, *, depth=1, limit=50) -> Subgraph
```

`neighbors` respects `limit`. Missing `node_id` returns an empty `Subgraph`.

**Test condition:** `graph_engine="networkx"` with the small knowledge subset in Git.

### InvestigationEngine (Person 2)

```python
def investigate(alert, config, *, on_step=None) -> Investigation
```

**Never raises.** On error it returns `Investigation(status="failed", error=...)`. Calls `on_step` for each `AgentStep` as it completes. Actions target only entities of the alert.

**Test condition:** mocks for every other port.

### SecurityGuard (Person 3)

```python
def check_input(text, *, origin) -> GuardResult
def filter_context(items) -> list[RetrievedItem]
def redact(text) -> str
def validate_action(alert, action) -> ActionCheck
```

`validate_action` returns `ActionCheck(valid=False)` when `action.target_id` is not an entity of `alert`.

**Test condition:** temporary `database_path`; a clean item from every source in `KNOWLEDGE_SOURCES`, with a matching kind, is kept.

### AuditSink (Person 3)

```python
def append(event) -> str  # returns entry hash
```

**Test condition:** temporary `database_path`.

## How to switch from mock to real

Set the relevant backend environment variable in `.env`:

```bash
MODEL_BACKEND=basic    # use Ollama via basic_model.py
MODEL_BACKEND=real     # use Person 1's full implementation

RETRIEVER_BACKEND=real
GRAPH_BACKEND=real
ENGINE_BACKEND=real
GUARD_BACKEND=real
AUDIT_BACKEND=real
```

Then run `build_runtime()` — it picks up the setting automatically.

## Full example

```python
from cybersoc.shared.contracts import Alert, InvestigationConfig
from cybersoc.shared.factory import Settings, build_runtime

rt = build_runtime(Settings())          # all mock by default

alert = Alert(
    id="alert:0001", timestamp="2024-03-15T08:23:11Z",
    source="SIEM", title="Brute force", description="...",
)
inv = rt.engine.investigate(alert, InvestigationConfig(), on_step=print)
print(inv.status, inv.analysis.verdict if inv.analysis else "failed")
```

## Obligations for each section

### Person 1
- Expose `create_model_client(settings)` at `cybersoc.models.factory`.
- Must be testable with a fake OpenAI-compatible server on `127.0.0.1` (no GPU, no network).

### Person 2
- Expose `create_retriever(settings, *, graph)` at `cybersoc.rag.factory`.
- Expose `create_graph_store(settings)` at `cybersoc.graph.factory`.
- Expose `create_engine(settings, *, model, retriever, graph, guard, audit)` at `cybersoc.agents.factory`.
- Retriever must work with `embedding_model="test-hash"` and a temporary `chroma_path`.
- Graph must work with `graph_engine="networkx"`.

### Person 3
- Expose `create_guard(settings)` at `cybersoc.security.factory`.
- Expose `create_audit_sink(settings)` at `cybersoc.audit.factory`.
- Guard and audit must work with a temporary `database_path`.
