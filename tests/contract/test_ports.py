"""Conformance suite for all ports. Runs on mock; runs on real when factory module exists."""
from __future__ import annotations

import importlib
from datetime import UTC, datetime
from typing import Any

import pytest

from cybersoc.shared.contracts import (
    KNOWLEDGE_SOURCES,
    ActionType,
    Alert,
    AuditEvent,
    Entity,
    Event,
    GuardResult,
    InvestigationConfig,
    ProposedAction,
    RetrievalMode,
    RetrievedItem,
    Severity,
    Verdict,
)
from cybersoc.shared.factory import Settings
from cybersoc.shared.mocks import (
    create_audit_sink,
    create_engine,
    create_graph_store,
    create_guard,
    create_model_client,
    create_retriever,
)

# ---------- Helpers ----------

def _make_alert(alert_id: str = "alert:0001") -> Alert:
    return Alert(
        id=alert_id,
        timestamp=datetime(2024, 1, 1, tzinfo=UTC),
        source="test",
        title="Test alert",
        description="Test description",
        entities=[Entity(id="ip:192.0.2.1", type="ip", value="192.0.2.1")],
        events=[Event(id="evt:0001-1", timestamp=datetime(2024, 1, 1, tzinfo=UTC),
                      message="test event")],
    )


def _make_config() -> InvestigationConfig:
    return InvestigationConfig()


def _try_import_real(module_path: str) -> Any | None:
    try:
        return importlib.import_module(module_path)
    except ModuleNotFoundError:
        return None
    # ImportError (module exists but broken) must propagate


def _real_settings() -> Settings:
    return Settings(
        embedding_model="test-hash",
        chroma_path="/tmp/test-chroma",
        graph_engine="networkx",
        database_path=":memory:",
    )


# ---------- ModelClient conformance ----------

def _test_model_client(client: Any) -> None:
    from cybersoc.shared.contracts import Message
    messages = [Message(role="user", content="Analyse this alert.")]
    resp = client.generate(messages)
    assert isinstance(resp.text, str)
    assert isinstance(resp.model, str)
    assert resp.prompt_tokens >= 0
    assert resp.completion_tokens >= 0
    assert resp.latency_ms >= 0


def test_mock_model_client():
    s = Settings()
    client = create_model_client(s)
    _test_model_client(client)


def test_real_model_client_if_available():
    mod = _try_import_real("cybersoc.models.factory")
    if mod is None:
        pytest.skip("cybersoc.models not yet implemented")
    _real_settings()
    # Requires a fake OpenAI-compatible server started by the test; skipped for now
    pytest.skip("Real model client requires a live server — test in models suite")


# ---------- Retriever conformance ----------

def _test_retriever(retriever: Any) -> None:
    alert = _make_alert()
    # NONE must return empty
    result = retriever.retrieve("brute force", alert=alert, mode=RetrievalMode.NONE, k=5)
    assert result == []

    # VECTOR must return at most k items
    result = retriever.retrieve("brute force", alert=alert, mode=RetrievalMode.VECTOR, k=3)
    assert len(result) <= 3
    for item in result:
        assert isinstance(item, RetrievedItem)
        assert item.score >= 0

    # HYBRID must return at most k items
    result = retriever.retrieve("brute force", alert=alert, mode=RetrievalMode.HYBRID, k=5)
    assert len(result) <= 5


def test_mock_retriever():
    s = Settings()
    graph = create_graph_store(s)
    retriever = create_retriever(s, graph=graph)
    _test_retriever(retriever)


def test_real_retriever_if_available():
    mod = _try_import_real("cybersoc.rag.factory")
    if mod is None:
        pytest.skip("cybersoc.rag not yet implemented")
    s = _real_settings()
    graph = _try_import_real("cybersoc.graph.factory")
    g = graph.create_graph_store(s) if graph else create_graph_store(s)
    retriever = mod.create_retriever(s, graph=g)
    _test_retriever(retriever)


# ---------- GraphStore conformance ----------

def _test_graph_store(graph: Any) -> None:
    alert = _make_alert()
    graph.add_alert(alert)
    subgraph = graph.neighbors("ip:192.0.2.1")
    assert hasattr(subgraph, "nodes")
    assert hasattr(subgraph, "edges")
    # Must respect limit
    subgraph2 = graph.neighbors("ip:192.0.2.1", limit=1)
    assert len(subgraph2.nodes) <= 1


def test_mock_graph_store():
    s = Settings()
    graph = create_graph_store(s)
    _test_graph_store(graph)


def test_real_graph_store_if_available():
    mod = _try_import_real("cybersoc.graph.factory")
    if mod is None:
        pytest.skip("cybersoc.graph not yet implemented")
    s = _real_settings()
    graph = mod.create_graph_store(s)
    _test_graph_store(graph)


# ---------- SecurityGuard conformance ----------

def _test_guard(guard: Any) -> None:
    alert = _make_alert()

    result = guard.check_input("hello world", origin="test")
    assert isinstance(result, GuardResult)
    assert isinstance(result.allowed, bool)
    assert isinstance(result.text, str)

    items = [RetrievedItem(id="attack:T1110", kind="attack", title="BF",
                           text="desc", score=0.9, source="mitre_attack")]
    filtered = guard.filter_context(items)
    assert isinstance(filtered, list)

    redacted = guard.redact("some text")
    assert isinstance(redacted, str)

    action = ProposedAction(id="act:1", type=ActionType.BLOCK_IP,
                            target_id="ip:192.0.2.1", reason="test")
    check = guard.validate_action(alert, action)
    assert check.valid is True

    bad_action = ProposedAction(id="act:2", type=ActionType.ISOLATE_HOST,
                                target_id="host:NOT-IN-ALERT", reason="test")
    check2 = guard.validate_action(alert, bad_action)
    assert check2.valid is False


def test_mock_guard():
    s = Settings()
    guard = create_guard(s)
    _test_guard(guard)


def test_real_guard_if_available():
    mod = _try_import_real("cybersoc.security.factory")
    if mod is None:
        pytest.skip("cybersoc.security not yet implemented")
    s = _real_settings()
    guard = mod.create_guard(s)
    _test_guard(guard)


# One clean item per source, with the kind given in docs/CONTRACTS.md
_CLEAN_ITEMS = {
    "mitre_attack": ("attack:T1110", "attack"),
    "cwe": ("cwe:CWE-89", "cwe"),
    "cisa_kev": ("cve:CVE-2017-0144", "cve"),
    "nvd": ("cve:CVE-2021-34527", "cve"),
    "playbook": ("playbook:phishing", "playbook"),
    "threat_intel": ("threat_intel:apt29", "threat_intel"),
    "alert_log": ("evt:0001-1", "log"),
}


def test_clean_items_cover_every_source():
    assert set(_CLEAN_ITEMS) == set(KNOWLEDGE_SOURCES)


@pytest.mark.parametrize("source", KNOWLEDGE_SOURCES)
def test_real_guard_keeps_a_clean_item_from_each_source(source):
    mod = _try_import_real("cybersoc.security.factory")
    if mod is None:
        pytest.skip("cybersoc.security not yet implemented")
    item_id, kind = _CLEAN_ITEMS[source]
    item = RetrievedItem(id=item_id, kind=kind, title="Reference entry",
                         text="Repeated failed logins were followed by a success.", score=0.9, source=source)
    assert mod.create_guard(_real_settings()).filter_context([item]) == [item]


# ---------- AuditSink conformance ----------

def _test_audit_sink(sink: Any) -> None:
    event = AuditEvent(event_type="prompt", actor="test", payload={"k": "v"})
    h = sink.append(event)
    assert isinstance(h, str)
    assert len(h) > 0


def test_mock_audit_sink():
    s = Settings()
    sink = create_audit_sink(s)
    _test_audit_sink(sink)


def test_real_audit_sink_if_available():
    mod = _try_import_real("cybersoc.audit.factory")
    if mod is None:
        pytest.skip("cybersoc.audit not yet implemented")
    s = _real_settings()
    sink = mod.create_audit_sink(s)
    _test_audit_sink(sink)


# ---------- InvestigationEngine conformance ----------

def _test_engine(engine: Any, alert: Alert | None = None) -> None:
    a = alert or _make_alert()
    cfg = _make_config()
    steps: list[Any] = []

    inv = engine.investigate(a, cfg, on_step=steps.append)

    assert inv.alert_id == a.id
    assert inv.status in ("awaiting_approval", "completed", "failed")
    assert len(steps) >= 1

    if inv.status == "failed":
        assert inv.error is not None
        return

    assert inv.analysis is not None
    assert 0.0 <= inv.analysis.confidence <= 1.0

    # Actions must only target entities of the alert
    entity_ids = {e.id for e in a.entities} | {None}
    for action in inv.actions:
        assert action.target_id in entity_ids, (
            f"Action target {action.target_id!r} not in alert entities {entity_ids}"
        )

    # Steps from all 6 agents
    agent_names = {s.agent for s in steps}
    expected = {"triage", "rag", "knowledge_graph", "threat_intel", "investigation", "response"}
    assert expected <= agent_names, f"Missing agent steps: {expected - agent_names}"


def test_mock_engine_normal():
    s = Settings()
    model = create_model_client(s)
    graph = create_graph_store(s)
    retriever = create_retriever(s, graph=graph)
    guard = create_guard(s)
    audit = create_audit_sink(s)
    engine = create_engine(s, model=model, retriever=retriever, graph=graph,
                           guard=guard, audit=audit)
    _test_engine(engine)


def test_mock_engine_out_of_scope():
    s = Settings()
    model = create_model_client(s)
    graph = create_graph_store(s)
    retriever = create_retriever(s, graph=graph)
    guard = create_guard(s)
    audit = create_audit_sink(s)
    engine = create_engine(s, model=model, retriever=retriever, graph=graph,
                           guard=guard, audit=audit)

    oos_alert = Alert(
        id="alert:0011",
        timestamp=datetime(2024, 1, 1, tzinfo=UTC),
        source="test",
        title="Single auth event",
        description="Insufficient data.",
        entities=[Entity(id="user:temp_user01", type="user", value="temp_user01")],
        events=[Event(id="evt:0011-1", timestamp=datetime(2024, 1, 1, tzinfo=UTC),
                      message="Login event")],
        metadata={"out_of_scope": True},
    )
    inv = engine.investigate(oos_alert, _make_config())
    assert inv.analysis is not None
    assert inv.analysis.out_of_scope is True
    assert inv.analysis.verdict == Verdict.BENIGN
    assert inv.analysis.severity == Severity.LOW
    assert inv.analysis.claims == []
    for action in inv.actions:
        assert action.type in (ActionType.CREATE_TICKET, ActionType.NO_ACTION)


def test_mock_engine_survives_model_failure():
    """Engine must return status=failed rather than raising when model errors."""
    from cybersoc.shared.contracts import Message

    s = Settings()

    class _FailingModel:
        def generate(self, messages: list[Message], **kw: Any) -> Any:
            raise RuntimeError("model unavailable")

    graph = create_graph_store(s)
    retriever = create_retriever(s, graph=graph)
    guard = create_guard(s)
    audit = create_audit_sink(s)
    engine = create_engine(s, model=_FailingModel(), retriever=retriever,
                           graph=graph, guard=guard, audit=audit)
    inv = engine.investigate(_make_alert(), _make_config())
    assert inv.status == "failed"
    assert inv.error is not None


def test_real_engine_if_available():
    mod = _try_import_real("cybersoc.agents.factory")
    if mod is None:
        pytest.skip("cybersoc.agents not yet implemented")
    s = Settings()
    model = create_model_client(s)
    graph = create_graph_store(s)
    retriever = create_retriever(s, graph=graph)
    guard = create_guard(s)
    audit = create_audit_sink(s)
    engine = mod.create_engine(s, model=model, retriever=retriever,
                               graph=graph, guard=guard, audit=audit)
    _test_engine(engine)
