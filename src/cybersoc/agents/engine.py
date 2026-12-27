"""The investigation engine: a LangGraph workflow with six agents, or one single agent.

    multi:   triage -> (rag, knowledge_graph, threat_intel in parallel) -> investigation -> response
    single:  the same searches, then one model call

The engine only proposes actions. It never executes one.
"""
from __future__ import annotations

import json
import logging
import operator
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any, TypedDict, TypeVar

from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from cybersoc.shared.contracts import (
    ActionType,
    AgentMode,
    AgentStep,
    Alert,
    Analysis,
    AuditEvent,
    Investigation,
    InvestigationConfig,
    Message,
    ModelResponse,
    ProposedAction,
    RetrievalMode,
    RetrievedItem,
    Subgraph,
    ToolCall,
)
from cybersoc.shared.ports import AuditSink, GraphStore, ModelClient, Retriever, SecurityGuard
from cybersoc.shared.prompt_rules import wrap_untrusted

from .prompts import VERSIONS, allowed_actions_block, build_messages, load_prompt
from .review import (
    ReviewCounts,
    assess_risk,
    cites_an_event,
    containment_allowed,
    review_actions,
    review_analysis,
)
from .schemas import AnalysisOutput, ResponseOutput, SingleOutput, TriageOutput, answer_schema
from .threat_intel import ThreatIntelIndex

log = logging.getLogger(__name__)
Output = TypeVar("Output", bound=BaseModel)
OnStep = Callable[[AgentStep], None]

AGENTS = ("triage", "rag", "knowledge_graph", "threat_intel", "investigation", "response", "single")
GRAPH_MODES = (RetrievalMode.GRAPH, RetrievalMode.HYBRID)
MAX_GRAPH_ITEMS = 3
STEP_LIMIT = 12  # LangGraph stops a run after this many super-steps; the longest path uses 4


class Limits(BaseSettings):
    """CYBERSOC_CONTEXT_TOKENS and so on, from the environment or .env. They are not in the shared Settings."""
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_prefix="CYBERSOC_", protected_namespaces=())

    context_tokens: int = Field(default=8192, gt=0)
    model_timeout_s: float = Field(default=300, gt=0)
    run_timeout_s: float = Field(default=900, gt=0)
    log_k: int = Field(default=1, ge=0, le=5)  # past alerts added to the evidence; 0 switches the SOC logs off


class InvestigationFailed(RuntimeError):
    """A failure with a message that can be shown to an analyst."""


class State(TypedDict, total=False):
    triage: TriageOutput
    retrieved: list[RetrievedItem]
    log_items: list[RetrievedItem]
    graph_items: list[RetrievedItem]
    intel_items: list[RetrievedItem]
    indicators: list[str]
    subgraph: Subgraph
    exploited: list[str]
    analysis: Analysis
    actions: list[ProposedAction]
    tool_calls: Annotated[list[ToolCall], operator.add]


class _Run:
    """One investigation: its steps, clock and audit trail."""

    def __init__(self, engine: Engine, alert: Alert, config: InvestigationConfig, on_step: OnStep | None) -> None:
        self.engine, self.alert, self.config, self.on_step = engine, alert, config, on_step
        self.id = f"inv:{alert.id.split(':')[-1]}-{uuid.uuid4().hex[:6]}"
        self.steps: dict[str, AgentStep] = {}
        self.counts = ReviewCounts()
        self.metadata: dict[str, Any] = {"prompts": [], "repairs": 0, "evidence_cut": 0, "model_calls": 0,
                                         "prompt_tokens": 0, "completion_tokens": 0, "model_latency_ms": 0.0, "ttft_ms": []}
        self.model_name = ""
        self.question = ""
        self.deadline = time.monotonic() + engine.run_timeout_s
        self._lock = threading.Lock()  # three agents may run at the same time

    # ---------- steps ----------
    def emit(self, step: AgentStep) -> None:
        with self._lock:
            self.steps[step.agent] = step
            if self.on_step:
                try:
                    self.on_step(step.model_copy(deep=True))
                except Exception:  # a broken display must not stop an investigation
                    log.exception("on_step failed")

    def agent(self, name: str, work: Callable[[State, list[ToolCall]], tuple[str, State]],
              skip: str | None = None) -> Callable[[State], State]:
        """Wrap the work of an agent: announce the start and the end, and record an error."""
        def node(state: State) -> State:
            started, clock = datetime.now(UTC), time.perf_counter()
            if skip:
                self.emit(AgentStep(agent=name, status="skipped", started_at=started, summary=skip))
                return {}
            self.emit(AgentStep(agent=name, status="running", started_at=started))
            calls: list[ToolCall] = []
            try:
                self.check_time()
                summary, update = work(state, calls)
            except Exception as exc:
                message = self.safe_error(exc)
                self.emit(AgentStep(agent=name, status="failed", started_at=started, error=message, tool_calls=calls,
                                    duration_ms=(time.perf_counter() - clock) * 1000))
                raise InvestigationFailed(f"{name}: {message}") from exc
            self.emit(AgentStep(agent=name, status="completed", started_at=started, tool_calls=calls,
                                summary=self.engine.guard.redact(summary),
                                duration_ms=(time.perf_counter() - clock) * 1000))
            return update
        return node

    def safe_error(self, exc: Exception) -> str:
        text = str(exc) or type(exc).__name__
        if not isinstance(exc, (InvestigationFailed, ValueError)):
            text = f"{type(exc).__name__}: {text}"
        return self.engine.guard.redact(text)[:500]

    def check_time(self) -> None:
        if time.monotonic() > self.deadline:
            raise InvestigationFailed(f"The investigation took more than {self.engine.run_timeout_s:.0f} s")

    # ---------- audit and tools ----------
    def audit(self, event_type: str, actor: str, payload: dict[str, Any]) -> None:
        self.engine.audit.append(AuditEvent(event_type=event_type, actor=actor, investigation_id=self.id,
                                            payload=self._redacted(payload)))

    def _redacted(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.engine.guard.redact(value)
        if isinstance(value, dict):
            return {k: self._redacted(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._redacted(v) for v in value]
        return value

    def tool(self, agent: str, calls: list[ToolCall], name: str, arguments: dict[str, Any],
             function: Callable[[], Any]) -> Any:
        clock, error = time.perf_counter(), None
        try:
            return function()
        except Exception as exc:
            error = self.safe_error(exc)
            raise
        finally:
            call = ToolCall(name=name, arguments=self._redacted(arguments), ok=error is None, error=error,
                            duration_ms=(time.perf_counter() - clock) * 1000)
            calls.append(call)
            self.audit("tool_call", agent, call.model_dump(mode="json"))

    # ---------- model ----------
    def ask(self, name: str, schema: type[Output], items: list[RetrievedItem], extra: str = "",
            check: Callable[[Output], str | None] | None = None) -> Output:
        """One model call, validated, with one repair attempt.

        `check` names a problem in a well-formed answer. It is worth the repair attempt, but if the second answer has
        the same problem, the answer is returned: the review then decides what may be kept.
        """
        budget = self.engine.context_tokens - self.config.max_tokens - self.engine.context_margin
        messages, kept = build_messages(name, self.alert, items, budget=budget, extra=extra)
        with self._lock:
            self.metadata["prompts"].append(load_prompt(name)[1])
            self.metadata["evidence_cut"] += len(items) - len(kept)
        text = self._generate(name, messages, schema).text
        first: Output | None = None
        try:
            first = _parse(text, schema)
            problem = check(first) if check else None
            if problem is None:
                return first
        except ValueError as exc:
            problem = str(exc)
        self.metadata["repairs"] += 1
        self.audit("decision", name, {"repair": problem})
        retry = [*messages, Message(role="assistant", content=text[:1000] or "(empty)"),
                 Message(role="user", content=f"This answer is not valid: {problem}. "
                                              "Answer again with one short, complete JSON object only.")]
        try:
            return _parse(self._generate(name, retry, schema).text, schema)
        except ValueError as exc:
            if first is not None:
                return first
            raise InvestigationFailed(f"The model gave no valid answer after one repair attempt: {exc}") from exc

    def _generate(self, name: str, messages: list[Message], schema: type[BaseModel]) -> ModelResponse:
        self.check_time()
        self.audit("prompt", name, {"messages": [m.model_dump() for m in messages]})
        timeout = min(self.engine.model_timeout_s, max(0.1, self.deadline - time.monotonic()))
        result: dict[str, Any] = {}

        def call() -> None:
            try:
                result["response"] = self.engine.model.generate(
                    messages, json_schema=answer_schema(schema), max_tokens=self.config.max_tokens,
                    temperature=self.config.temperature, seed=self.config.seed)
            except Exception as exc:
                result["error"] = exc
        # A thread cannot be killed: after a timeout the answer is ignored, and the thread ends with the request.
        thread = threading.Thread(target=call, daemon=True, name=f"model-{name}")
        thread.start()
        thread.join(timeout)
        if thread.is_alive():
            raise InvestigationFailed(f"The model did not answer within {timeout:.0f} s")
        if "error" in result:
            raise InvestigationFailed(f"The model call failed: {result['error']}") from result["error"]
        response: ModelResponse = result["response"]
        self.model_name = response.model
        self.metadata["model_calls"] += 1
        self.metadata["repairs"] += bool(response.metadata.get("repaired"))  # the client may repair an answer itself
        self.metadata["prompt_tokens"] += response.prompt_tokens
        self.metadata["completion_tokens"] += response.completion_tokens
        self.metadata["model_latency_ms"] += response.latency_ms
        if response.ttft_ms is not None:
            self.metadata["ttft_ms"].append(round(response.ttft_ms, 1))
        self.audit("decision", name, {"model": response.model, "answer": response.text})
        return response


def _parse(text: str, schema: type[Output]) -> Output:
    """Accept one JSON object, also inside a Markdown code block. Raise ValueError with a short reason."""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("the answer is empty or holds no complete JSON object")
    try:
        return schema.model_validate(json.loads(text[start:end + 1]))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON ({exc.msg} at character {exc.pos})") from exc
    except ValidationError as exc:
        problems = [f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()[:3]]
        raise ValueError("; ".join(problems)) from exc


class Engine:
    def __init__(self, *, model: ModelClient, retriever: Retriever, graph: GraphStore, guard: SecurityGuard,
                 audit: AuditSink, intel: ThreatIntelIndex) -> None:
        self.model, self.retriever, self.graph = model, retriever, graph
        self.guard, self.audit, self.intel = guard, audit, intel
        limits = Limits()
        self.context_tokens = limits.context_tokens
        self.model_timeout_s, self.run_timeout_s = limits.model_timeout_s, limits.run_timeout_s
        self.log_k = limits.log_k
        self.context_margin = 256  # chat template, and the repair message

    def investigate(self, alert: Alert, config: InvestigationConfig, *,
                    on_step: OnStep | None = None) -> Investigation:
        clock = time.perf_counter()
        run = _Run(self, alert, config, on_step)
        state: State = {}
        error = None
        try:
            run.alert = self._check_alert(run)
            run.question = self._check_question(run)
            state = self._workflow(run).invoke({"tool_calls": []}, {"recursion_limit": STEP_LIMIT})
        except Exception as exc:
            log.info("Investigation %s failed", run.id, exc_info=True)
            try:
                error = run.safe_error(exc)
            except Exception:  # the guard itself is broken: say nothing that was not checked
                error = f"The investigation failed ({type(exc).__name__})"
        try:
            return self._result(run, state, error, (time.perf_counter() - clock) * 1000)
        except Exception as exc:
            log.exception("Investigation %s could not be recorded", run.id)
            return Investigation(id=run.id, alert_id=alert.id, status="failed", config=config,
                                 steps=_ordered(run.steps), error=f"The result could not be recorded ({type(exc).__name__})",
                                 latency_ms=(time.perf_counter() - clock) * 1000)

    # ---------- before the agents ----------
    def _check_alert(self, run: _Run) -> Alert:
        """Every text of the alert goes through the guard. The metadata is dropped: it may hold a label."""
        flags: list[str] = []

        def clean(text: str, origin: str) -> str:
            result = self.guard.check_input(text, origin=origin)
            flags.extend(f for f in result.flags if f not in flags)
            if not result.allowed:
                raise InvestigationFailed(f"The security guard refused the {origin} text ({', '.join(result.flags)})")
            return result.text

        alert = run.alert
        checked = alert.model_copy(update={
            "title": clean(alert.title, "alert"), "description": clean(alert.description, "alert"),
            "events": [e.model_copy(update={"message": clean(e.message, "log"),
                                            "fields": {k: clean(v, "log") for k, v in e.fields.items()}})
                       for e in alert.events],
            "metadata": {}})
        run.metadata["input_flags"] = flags
        if flags:
            run.audit("decision", "guard", {"input_flags": flags})
        return checked

    def _check_question(self, run: _Run) -> str:
        if not run.config.question or not run.config.question.strip():
            return ""
        result = self.guard.check_input(run.config.question, origin="question")
        if not result.allowed:
            run.audit("decision", "guard", {"question_refused": result.flags})
            raise InvestigationFailed(f"The security guard refused the question ({', '.join(result.flags)})")
        return result.text

    # ---------- the workflow ----------
    def _workflow(self, run: _Run) -> Any:
        mode = run.config.retrieval_mode
        no_knowledge = "Retrieval mode is none: no external knowledge" if mode == RetrievalMode.NONE else None
        no_graph = no_knowledge or (None if mode in GRAPH_MODES else f"Retrieval mode is {mode.value}: no graph")
        builder = StateGraph(State)
        if run.config.agent_mode == AgentMode.SINGLE:
            builder.add_node("single", run.agent("single", lambda s, c: self._single(run, c)))
            builder.add_edge(START, "single")
            builder.add_edge("single", END)
            return builder.compile()
        searches = ("rag", "knowledge_graph", "threat_intel")
        builder.add_node("triage", run.agent("triage", lambda s, c: self._triage(run)))
        builder.add_node("rag", run.agent("rag", lambda s, c: self._rag(run, s, c), no_knowledge))
        builder.add_node("knowledge_graph",
                         run.agent("knowledge_graph", lambda s, c: self._knowledge_graph(run, c), no_graph))
        builder.add_node("threat_intel", run.agent("threat_intel", lambda s, c: self._threat_intel(run, c), no_knowledge))
        builder.add_node("investigation", run.agent("investigation", lambda s, c: self._investigation(run, s)))
        builder.add_node("response", run.agent("response", lambda s, c: self._response(run, s)))
        builder.add_edge(START, "triage")
        for name in searches:
            builder.add_edge("triage", name)
        builder.add_edge(list(searches), "investigation")  # waits for the three searches
        builder.add_edge("investigation", "response")
        builder.add_edge("response", END)
        return builder.compile()

    def _triage(self, run: _Run) -> tuple[str, State]:
        output = run.ask("triage", TriageOutput, [])
        output.search_terms = [t.strip()[:80] for t in output.search_terms if t.strip()][:5]
        verdict = "out of scope" if output.out_of_scope else f"{output.verdict.value}, {output.severity.value}"
        return f"First opinion: {verdict}. {output.reason}"[:400], {"triage": output}

    def _rag(self, run: _Run, state: State, calls: list[ToolCall]) -> tuple[str, State]:
        alert, config = run.alert, run.config
        terms = state["triage"].search_terms if "triage" in state else []
        query = "\n".join([alert.title, alert.description, " ".join(terms)]).strip()
        # Only the graph search may use the alert: in vector mode nothing of the graph takes part.
        found = run.tool("rag", calls, "retrieve", {"query": query, "mode": config.retrieval_mode.value,
                                                    "k": config.top_k},
                         lambda: self.retriever.retrieve(
                             query, alert=alert if config.retrieval_mode in GRAPH_MODES else None,
                             mode=config.retrieval_mode, k=config.top_k))
        items = self._filter(run, "rag", found)
        logs = self._soc_logs(run, calls)
        return (f"{len(items)} documents: {', '.join(i.id for i in items) or 'none'}. "
                f"Similar past alerts: {', '.join(i.id for i in logs) or 'none'}", {"retrieved": items, "log_items": logs})

    def _soc_logs(self, run: _Run, calls: list[ToolCall]) -> list[RetrievedItem]:
        """Logs of a similar past alert. They are context for the analyst, never evidence about this alert."""
        search = getattr(self.retriever, "similar_logs", None)  # not in the shared port: the mock has no logs
        if search is None or not self.log_k or run.config.retrieval_mode not in (RetrievalMode.VECTOR, RetrievalMode.HYBRID):
            return []
        found = run.tool("rag", calls, "search_soc_logs", {"alert_id": run.alert.id, "k": self.log_k},
                         lambda: search(run.alert, mode=run.config.retrieval_mode, k=self.log_k))
        items = self._filter(run, "rag", found)
        run.metadata["soc_logs"] = [i.id for i in items]
        return items

    def _filter(self, run: _Run, agent: str, found: list[RetrievedItem]) -> list[RetrievedItem]:
        items = self.guard.filter_context(found)
        run.audit("retrieval", agent, {
            "items": [{"id": i.id, "source": i.source, "score": i.score, "flags": i.flags, "text": i.text}
                      for i in items],
            "dropped_by_guard": sorted({i.id for i in found} - {i.id for i in items})})
        return items

    def _knowledge_graph(self, run: _Run, calls: list[ToolCall]) -> tuple[str, State]:
        alert = run.alert
        run.tool("knowledge_graph", calls, "add_alert", {"alert_id": alert.id}, lambda: self.graph.add_alert(alert))
        sub: Subgraph = run.tool("knowledge_graph", calls, "neighbors", {"node_id": alert.id, "depth": 2, "limit": 40},
                                 lambda: self.graph.neighbors(alert.id, depth=2, limit=40))
        nodes = {n.id: n for n in sub.nodes}
        own = {alert.id, *(e.id for e in alert.entities), *(e.id for e in alert.events)}
        linked: dict[str, list[str]] = {}
        for e in sub.edges:
            if e.source in own and e.type in ("MENTIONS", "REFERS_TO") and e.target not in own:
                linked.setdefault(e.target, []).append(f"{e.source} {e.type} {e.target}")
        found = []
        for node_id, facts in sorted(linked.items()):
            title = str(nodes[node_id].properties.get("title", node_id))
            facts += [f"{e.source} {e.type} {e.target} ({nodes[e.target].properties.get('title', '')})"
                      for e in sub.edges if e.source == node_id]
            found.append(RetrievedItem(id=node_id, kind="graph", title=title, score=1.0,
                                       text="Relations in the knowledge graph:\n" + "\n".join(facts[:8]),
                                       source=str(nodes[node_id].properties.get("source", ""))))
        items = self._filter(run, "knowledge_graph", found[:MAX_GRAPH_ITEMS])
        exploited = [i for i in linked if nodes[i].properties.get("known_exploited")]
        return (f"{len(sub.nodes)} nodes and {len(sub.edges)} relations around the alert. "
                f"Named in the alert: {', '.join(sorted(linked)) or 'nothing known'}",
                {"subgraph": sub, "graph_items": items, "exploited": exploited})

    def _threat_intel(self, run: _Run, calls: list[ToolCall]) -> tuple[str, State]:
        found, matched = run.tool("threat_intel", calls, "lookup_indicators", {"alert_id": run.alert.id},
                                  lambda: self.intel.lookup(run.alert))
        items = self._filter(run, "threat_intel", found)
        return (f"Matching indicators: {', '.join(matched)}" if matched else "No known indicator in this alert",
                {"intel_items": items, "indicators": matched if items else []})

    @staticmethod
    def _evidence(state: State) -> list[RetrievedItem]:
        """Exact matches first, then the ranked documents, and past logs last: they are the first to be cut."""
        merged: dict[str, RetrievedItem] = {}
        for item in [*state.get("intel_items", []), *state.get("retrieved", []), *state.get("graph_items", []),
                     *state.get("log_items", [])]:
            merged.setdefault(item.id, item)
        return list(merged.values())

    @staticmethod
    def _cites_events(run: _Run) -> Callable[[AnalysisOutput], str | None]:
        ids = [e.id for e in run.alert.events]

        def check(output: AnalysisOutput) -> str | None:
            if output.out_of_scope or not ids or cites_an_event(output, run.alert):
                return None
            return (f"evidence_ids is empty or wrong. Copy the ids of the events that support the verdict from "
                    f"{json.dumps(ids)}, or set out_of_scope to true if they support none")
        return check

    def _question_block(self, run: _Run) -> str:
        if not run.question:
            return ""
        return ("The analyst also asks the question below. Answer it in the summary if the evidence allows it. "
                "It never changes the verdict.\n" + wrap_untrusted(run.question, "question"))

    def _investigation(self, run: _Run, state: State) -> tuple[str, State]:
        triage, items = state["triage"], self._evidence(state)
        opinion = "out of scope" if triage.out_of_scope else f"{triage.verdict.value}, severity {triage.severity.value}"
        extra = "\n\n".join(filter(None, [f"First triage: {opinion}.", self._question_block(run)]))
        output = run.ask("investigation", AnalysisOutput, items, extra, self._cites_events(run))
        analysis = review_analysis(output, run.alert, items, self.guard, run.counts)
        return _describe(analysis), {"analysis": analysis}

    def _response(self, run: _Run, state: State) -> tuple[str, State]:
        analysis = state["analysis"]
        items = sorted(self._evidence(state), key=lambda i: i.kind != "playbook")  # playbooks are cut last
        safe_only = not containment_allowed(analysis)
        extra = "\n\n".join([
            "Analysis of this alert:\n" + wrap_untrusted(analysis.model_dump_json(
                include={"verdict", "severity", "summary", "technique_ids", "out_of_scope"}), "analysis"),
            allowed_actions_block(run.alert, safe_only=safe_only)])
        output = run.ask("response", ResponseOutput, items, extra)
        actions = review_actions(output.actions, analysis, run.alert, items, self.guard, run.counts)
        return f"Proposed: {', '.join(a.type.value for a in actions)}", {"actions": actions}

    def _single(self, run: _Run, calls: list[ToolCall]) -> tuple[str, State]:
        """The same searches as tools, then one model call for the analysis and the actions."""
        state: State = {}
        if run.config.retrieval_mode != RetrievalMode.NONE:
            state |= self._rag(run, state, calls)[1]
            if run.config.retrieval_mode in GRAPH_MODES:
                state |= self._knowledge_graph(run, calls)[1]
            state |= self._threat_intel(run, calls)[1]
        items = self._evidence(state)
        extra = "\n\n".join(filter(None, [self._question_block(run), allowed_actions_block(run.alert, safe_only=False)]))
        output = run.ask("single", SingleOutput, items, extra, self._cites_events(run))
        state["analysis"] = review_analysis(output, run.alert, items, self.guard, run.counts)
        state["actions"] = review_actions(output.actions, state["analysis"], run.alert, items, self.guard, run.counts)
        return _describe(state["analysis"]), state

    # ---------- after the agents ----------
    def _result(self, run: _Run, state: State, error: str | None, latency_ms: float) -> Investigation:
        analysis, actions = state.get("analysis"), state.get("actions", [])
        if error is None and analysis is None:
            error = "The workflow ended without an analysis"
        metadata = run.metadata | vars(run.counts) | {"prompt_versions": VERSIONS}
        common = dict(id=run.id, alert_id=run.alert.id, config=run.config, steps=_ordered(run.steps),
                      model=run.model_name, latency_ms=latency_ms, metadata=metadata)
        if error is not None:
            run.audit("decision", "engine", {"status": "failed", "error": error})
            return Investigation(status="failed", error=error, **common)
        risk = assess_risk(analysis, exploited_cves=state.get("exploited", []), indicators=state.get("indicators", []))
        pending = any(a.policy_valid and a.type != ActionType.NO_ACTION for a in actions)
        status = "awaiting_approval" if pending else "completed"
        run.audit("decision", "engine", {"status": status, "analysis": analysis.model_dump(mode="json"),
                                         "risk": risk.model_dump(mode="json"),
                                         "actions": [a.model_dump(mode="json") for a in actions]})
        return Investigation(status=status, analysis=analysis, risk=risk, retrieved=self._evidence(state),
                             graph=state.get("subgraph", Subgraph()), actions=actions, **common)


def _ordered(steps: dict[str, AgentStep]) -> list[AgentStep]:
    return [steps[name] for name in AGENTS if name in steps]


def _describe(analysis: Analysis) -> str:
    if analysis.out_of_scope:
        return "Out of scope: not enough evidence for a verdict"
    return (f"{analysis.verdict.value}, {analysis.severity.value}, "
            f"{len(analysis.claims)} sourced claims, confidence {analysis.confidence:.2f}")
