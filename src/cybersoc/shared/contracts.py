"""Shared data contracts, version 2. Frozen after the foundation is pushed."""
from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CONTRACT_VERSION = "2.2"

# The only playbook ids allowed: "playbook:<id>", one Markdown file each, written by Person 2
PLAYBOOK_IDS = ("incident_response", "phishing", "soc_playbook", "endpoint_alerts",
                "brute_force", "lateral_movement", "exfiltration")

# The only values allowed in RetrievedItem.source. docs/CONTRACTS.md says which kind uses which.
KNOWLEDGE_SOURCES = ("mitre_attack", "cwe", "cisa_kev", "nvd", "playbook", "threat_intel", "alert_log")


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Verdict(str, Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    BENIGN = "benign"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RetrievalMode(str, Enum):
    NONE = "none"
    VECTOR = "vector"
    GRAPH = "graph"
    HYBRID = "hybrid"


class AgentMode(str, Enum):
    SINGLE = "single"
    MULTI = "multi"


class ActionType(str, Enum):
    BLOCK_IP = "block_ip"
    ISOLATE_HOST = "isolate_host"
    DISABLE_USER = "disable_user"
    CREATE_TICKET = "create_ticket"
    NO_ACTION = "no_action"


# ---------- Alerts ----------
class Entity(Contract):
    id: str  # "<type>:<value>", for example "host:WS-014"
    type: Literal["user", "host", "ip", "domain", "file", "process", "malware", "vulnerability"]
    value: str


class Event(Contract):
    id: str  # "evt:<alert number>-<n>", for example "evt:0001-1"
    timestamp: datetime
    message: str  # raw log text: UNTRUSTED
    fields: dict[str, str] = Field(default_factory=dict)


class Alert(Contract):
    id: str  # "alert:0001"
    timestamp: datetime
    source: str
    title: str
    description: str
    entities: list[Entity] = Field(default_factory=list)
    events: list[Event] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class GroundTruth(Contract):
    """Stored apart from alerts. Never shown to a model."""
    alert_id: str
    verdict: Verdict
    severity: Severity
    technique_ids: list[str] = Field(default_factory=list)  # "T1110"
    evidence_ids: list[str] = Field(default_factory=list)  # Event ids
    relevant_doc_ids: list[str] = Field(default_factory=list)  # "attack:T1110"
    acceptable_actions: list[ActionType]
    label_source: str
    human_reviewed: bool = False
    # True: too little evidence for any verdict. Then verdict="benign" and severity="low" by convention.
    out_of_scope: bool = False


# ---------- Model ----------
class Message(Contract):
    role: Literal["system", "user", "assistant"]
    content: str


class ModelResponse(Contract):
    text: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    ttft_ms: float | None = None
    latency_ms: float = 0
    metadata: dict[str, Any] = Field(default_factory=dict)


# ---------- Knowledge ----------
class RetrievedItem(Contract):
    id: str  # "attack:T1110", "cve:CVE-2021-34527", "cwe:CWE-78", "playbook:phishing"
    kind: Literal["attack", "cve", "cwe", "playbook", "threat_intel", "log", "graph"]
    title: str
    text: str  # UNTRUSTED
    score: float
    source: str  # one of KNOWLEDGE_SOURCES
    flags: list[str] = Field(default_factory=list)  # set by the security guard


class GraphNode(Contract):
    id: str
    label: str
    properties: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(Contract):
    source: str
    target: str
    type: str


class Subgraph(Contract):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


# ---------- Investigation ----------
class Claim(Contract):
    text: str
    source_ids: list[str] = Field(default_factory=list)  # Event or RetrievedItem ids


class Analysis(Contract):
    verdict: Verdict
    severity: Severity
    technique_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    summary: str
    claims: list[Claim] = Field(default_factory=list)
    confidence: float = Field(ge=0, le=1)
    # True: the evidence does not support a verdict. Then verdict="benign" and severity="low" by
    # convention: always check out_of_scope before reading verdict or severity.
    out_of_scope: bool = False


class RiskAssessment(Contract):
    score: int = Field(ge=0, le=100)
    level: Severity
    factors: list[str] = Field(default_factory=list)


class ProposedAction(Contract):
    id: str
    type: ActionType
    target_id: str | None = None  # an Entity id from the alert
    reason: str
    policy_valid: bool = False
    policy_reasons: list[str] = Field(default_factory=list)


class ToolCall(Contract):
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    ok: bool
    error: str | None = None
    duration_ms: float = 0


class AgentStep(Contract):
    agent: Literal["triage", "investigation", "rag", "knowledge_graph",
                   "threat_intel", "response", "single"]
    status: Literal["running", "completed", "failed", "skipped"]
    started_at: datetime
    duration_ms: float = 0
    summary: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    error: str | None = None


class InvestigationConfig(Contract):
    agent_mode: AgentMode = AgentMode.MULTI
    retrieval_mode: RetrievalMode = RetrievalMode.HYBRID
    top_k: int = Field(default=5, ge=1, le=20)
    max_tokens: int = Field(default=512, ge=16, le=4096)
    temperature: float = 0
    seed: int = 42
    question: str | None = Field(default=None, max_length=1000)  # analyst's question: UNTRUSTED


class Investigation(Contract):
    id: str
    alert_id: str
    status: Literal["awaiting_approval", "completed", "failed"]
    config: InvestigationConfig
    analysis: Analysis | None = None
    risk: RiskAssessment | None = None
    retrieved: list[RetrievedItem] = Field(default_factory=list)
    graph: Subgraph = Field(default_factory=Subgraph)
    actions: list[ProposedAction] = Field(default_factory=list)
    steps: list[AgentStep] = Field(default_factory=list)
    model: str = ""
    latency_ms: float = 0
    error: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


# ---------- Security and audit ----------
class GuardResult(Contract):
    allowed: bool
    text: str  # cleaned text to use from here on
    flags: list[str] = Field(default_factory=list)


class ActionCheck(Contract):
    valid: bool
    reasons: list[str] = Field(default_factory=list)


class AuditEvent(Contract):
    event_type: str  # "prompt", "retrieval", "decision", "tool_call", "approval", "execution"
    actor: str
    investigation_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


# ---------- Experiment results (results/summary.json is a list of these) ----------
class MetricValue(Contract):
    value: float
    ci_low: float | None = None
    ci_high: float | None = None
    unit: str = ""


class ExperimentResult(Contract):
    experiment_id: str  # "M1", "P2", "R3"
    comparison: str  # "model", "fine_tuning", "precision", "kv_cache", "retrieval", "agents"
    label: str
    status: Literal["completed", "not_run"]
    reason: str | None = None  # required in practice when status is "not_run"
    n: int = 0
    config: dict[str, Any] = Field(default_factory=dict)
    metrics: dict[str, MetricValue] = Field(default_factory=dict)
    hardware: str = ""
    git_commit: str = ""
    raw_file: str | None = None
