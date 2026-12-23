"""Deterministic, no-network mocks for every port. Used in tests and default config."""
from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from .contracts import (
    ActionCheck,
    ActionType,
    AgentStep,
    Alert,
    Analysis,
    AuditEvent,
    Claim,
    GraphEdge,
    GraphNode,
    GuardResult,
    Investigation,
    InvestigationConfig,
    Message,
    ModelResponse,
    ProposedAction,
    RetrievalMode,
    RetrievedItem,
    RiskAssessment,
    Severity,
    Subgraph,
    ToolCall,
    Verdict,
)

# Marker that test prompts may include to trigger error simulation
MOCK_ERROR_MARKER = "__mock_error__"
MOCK_EMPTY_MARKER = "__mock_empty__"

_SAMPLE_ITEMS: list[RetrievedItem] = [
    RetrievedItem(
        id="attack:T1110",
        kind="attack",
        title="Brute Force",
        text="Adversaries may use brute force techniques to gain access to accounts.",
        score=0.9,
        source="mitre_attack",
    ),
    RetrievedItem(
        id="playbook:brute_force",
        kind="playbook",
        title="Brute Force Response Playbook",
        text="1. Lock the account. 2. Reset credentials. 3. Review logs.",
        score=0.85,
        source="playbook",
    ),
    RetrievedItem(
        id="attack:T1021.002",
        kind="attack",
        title="SMB/Windows Admin Shares",
        text="Adversaries may use SMB to move laterally across the network.",
        score=0.8,
        source="mitre_attack",
    ),
]


# ---------- Mock ModelClient ----------

class _MockModelClient:
    def generate(
        self,
        messages: list[Message],
        *,
        json_schema: dict[str, Any] | None = None,
        max_tokens: int = 512,
        temperature: float = 0,
        seed: int = 42,
    ) -> ModelResponse:
        combined = " ".join(m.content for m in messages)
        if MOCK_ERROR_MARKER in combined:
            return ModelResponse(text="not valid json {{{{", model="mock", prompt_tokens=10,
                                 completion_tokens=5, latency_ms=1.0)
        if MOCK_EMPTY_MARKER in combined:
            return ModelResponse(text="", model="mock", prompt_tokens=10,
                                 completion_tokens=0, latency_ms=1.0)
        analysis = Analysis(
            verdict=Verdict.TRUE_POSITIVE,
            severity=Severity.HIGH,
            technique_ids=["T1110"],
            evidence_ids=["evt:0001-1"],
            summary="Repeated failed logins followed by a successful one indicate a brute force attack.",
            claims=[Claim(text="Multiple failed logins observed.", source_ids=["evt:0001-1"])],
            confidence=0.9,
        )
        return ModelResponse(
            text=analysis.model_dump_json(),
            model="mock",
            prompt_tokens=50,
            completion_tokens=80,
            latency_ms=5.0,
        )


def create_model_client(settings: Any) -> _MockModelClient:
    return _MockModelClient()


# ---------- Mock GraphStore ----------

class _MockGraphStore:
    def __init__(self) -> None:
        self._nodes: dict[str, GraphNode] = {}
        self._edges: list[GraphEdge] = []

    def add_alert(self, alert: Alert) -> None:
        alert_node = GraphNode(id=alert.id, label="Alert",
                               properties={"title": alert.title})
        self._nodes[alert.id] = alert_node
        for entity in alert.entities:
            if entity.id not in self._nodes:
                self._nodes[entity.id] = GraphNode(id=entity.id, label=entity.type,
                                                   properties={"value": entity.value})
            self._edges.append(GraphEdge(source=alert.id, target=entity.id, type="involves"))

    def neighbors(self, node_id: str, *, depth: int = 1, limit: int = 50) -> Subgraph:
        nodes: list[GraphNode] = []
        edges: list[GraphEdge] = []
        if node_id in self._nodes:
            nodes.append(self._nodes[node_id])
        for edge in self._edges:
            if edge.source == node_id or edge.target == node_id:
                edges.append(edge)
                for nid in (edge.source, edge.target):
                    if nid in self._nodes and self._nodes[nid] not in nodes:
                        nodes.append(self._nodes[nid])
        return Subgraph(nodes=nodes[:limit], edges=edges[:limit])


def create_graph_store(settings: Any) -> _MockGraphStore:
    return _MockGraphStore()


# ---------- Mock Retriever ----------

class _MockRetriever:
    def __init__(self, graph: Any) -> None:
        self._graph = graph

    def retrieve(
        self,
        query: str,
        *,
        alert: Alert | None = None,
        mode: RetrievalMode = RetrievalMode.HYBRID,
        k: int = 5,
    ) -> list[RetrievedItem]:
        if mode == RetrievalMode.NONE:
            return []
        return _SAMPLE_ITEMS[:k]


def create_retriever(settings: Any, *, graph: Any) -> _MockRetriever:
    return _MockRetriever(graph)


# ---------- Mock SecurityGuard ----------

class _MockGuard:
    def check_input(self, text: str, *, origin: str) -> GuardResult:
        return GuardResult(allowed=True, text=text)

    def filter_context(self, items: list[RetrievedItem]) -> list[RetrievedItem]:
        return items

    def redact(self, text: str) -> str:
        return text

    def validate_action(self, alert: Alert, action: ProposedAction) -> ActionCheck:
        # Only allow actions targeting entities of the alert
        entity_ids = {e.id for e in alert.entities} | {None}
        if action.target_id not in entity_ids:
            return ActionCheck(valid=False, reasons=["Target not an entity of this alert"])
        return ActionCheck(valid=True)


def create_guard(settings: Any) -> _MockGuard:
    return _MockGuard()


# ---------- Mock AuditSink ----------

class _MockAuditSink:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def append(self, event: AuditEvent) -> str:
        self.events.append(event)
        digest = hashlib.sha256(event.model_dump_json().encode()).hexdigest()[:16]
        return digest


def create_audit_sink(settings: Any) -> _MockAuditSink:
    return _MockAuditSink()


# ---------- Mock InvestigationEngine ----------

_AGENT_SEQUENCE = ("triage", "rag", "knowledge_graph", "threat_intel", "investigation", "response")


class _MockEngine:
    def __init__(
        self,
        settings: Any,
        *,
        model: Any,
        retriever: Any,
        graph: Any,
        guard: Any,
        audit: Any,
    ) -> None:
        self._settings = settings
        self._model = model
        self._retriever = retriever
        self._graph = graph
        self._guard = guard
        self._audit = audit

    def investigate(
        self,
        alert: Alert,
        config: InvestigationConfig,
        *,
        on_step: Callable[[AgentStep], None] | None = None,
    ) -> Investigation:
        inv_id = f"inv:{alert.id.split(':')[1]}-{uuid.uuid4().hex[:6]}"
        steps: list[AgentStep] = []
        now = datetime.now(tz=UTC)

        out_of_scope = alert.metadata.get("out_of_scope", False)

        def _emit(agent: str, summary: str, tool_calls: list[ToolCall] | None = None) -> AgentStep:
            step = AgentStep(
                agent=agent,  # type: ignore[arg-type]
                status="completed",
                started_at=now,
                duration_ms=10.0,
                summary=summary,
                tool_calls=tool_calls or [],
            )
            steps.append(step)
            if on_step:
                on_step(step)
            return step

        # Guard check via injected port
        guard_result = self._guard.check_input(alert.description, origin="alert")
        self._audit.append(AuditEvent(event_type="prompt", actor="mock_engine",
                                      investigation_id=inv_id,
                                      payload={"allowed": guard_result.allowed}))

        _emit("triage", f"Alert {alert.id} classified for investigation.")

        # Retrieval via injected port
        retrieved: list[RetrievedItem] = []
        if not out_of_scope:
            retrieved = self._retriever.retrieve(
                alert.title, alert=alert, mode=config.retrieval_mode, k=config.top_k
            )
            retrieved = self._guard.filter_context(retrieved)
        _emit("rag", f"Retrieved {len(retrieved)} items.",
              [ToolCall(name="retrieve", arguments={"k": config.top_k}, ok=True, duration_ms=5.0)])

        # Graph via injected port
        self._graph.add_alert(alert)
        subgraph = Subgraph()
        if alert.entities:
            subgraph = self._graph.neighbors(alert.entities[0].id)
        _emit("knowledge_graph", f"Graph has {len(subgraph.nodes)} nodes.")

        _emit("threat_intel", "Threat intel queried.")

        # Model via injected port
        messages = [Message(role="system", content="Analyse the alert."),
                    Message(role="user", content=alert.description)]
        try:
            resp = self._model.generate(messages, max_tokens=config.max_tokens,
                                        temperature=config.temperature, seed=config.seed)
            self._audit.append(AuditEvent(event_type="prompt", actor="mock_engine",
                                          investigation_id=inv_id,
                                          payload={"tokens": resp.completion_tokens}))
            analysis_data = json.loads(resp.text)
            analysis = Analysis(**analysis_data)
        except Exception as exc:
            _emit("investigation", f"Model failed: {exc}")
            return Investigation(
                id=inv_id, alert_id=alert.id, status="failed",
                config=config, error=str(exc), steps=steps,
            )

        if out_of_scope:
            analysis = Analysis(
                verdict=Verdict.BENIGN, severity=Severity.LOW,
                summary="Out of scope: insufficient evidence for a verdict.",
                confidence=0.1, out_of_scope=True,
            )

        _emit("investigation", f"Analysis complete: verdict={analysis.verdict.value}")

        # Risk
        risk_score = 10 if out_of_scope else (
            {"low": 20, "medium": 45, "high": 70, "critical": 90}[analysis.severity.value]
        )
        risk = RiskAssessment(
            score=risk_score,
            level=analysis.severity,
            factors=[] if out_of_scope else ["technique match", "repeated events"],
        )

        # Actions — must target an entity of the alert
        if out_of_scope or not alert.entities:
            actions = [ProposedAction(id="act:1", type=ActionType.CREATE_TICKET,
                                      reason="Out of scope: open a ticket for review.",
                                      policy_valid=True)]
        else:
            target = alert.entities[0].id
            action_type = ActionType.BLOCK_IP if alert.entities[0].type == "ip" else ActionType.ISOLATE_HOST
            actions = [ProposedAction(id="act:1", type=action_type, target_id=target,
                                      reason="Confirmed true positive. Contain the threat.",
                                      policy_valid=True)]
            # Validate via injected port
            check = self._guard.validate_action(alert, actions[0])
            actions[0].policy_valid = check.valid
            actions[0].policy_reasons = check.reasons

        _emit("response", f"Proposed {len(actions)} action(s).")

        self._audit.append(AuditEvent(event_type="decision", actor="mock_engine",
                                      investigation_id=inv_id,
                                      payload={"verdict": analysis.verdict.value}))

        return Investigation(
            id=inv_id,
            alert_id=alert.id,
            status="awaiting_approval",
            config=config,
            analysis=analysis,
            risk=risk,
            retrieved=retrieved,
            graph=subgraph,
            actions=actions,
            steps=steps,
            model="mock",
            latency_ms=50.0,
        )


def create_engine(
    settings: Any, *, model: Any, retriever: Any, graph: Any, guard: Any, audit: Any
) -> _MockEngine:
    return _MockEngine(settings, model=model, retriever=retriever, graph=graph,
                       guard=guard, audit=audit)
