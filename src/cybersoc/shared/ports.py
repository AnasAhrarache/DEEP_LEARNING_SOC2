"""Interfaces between the three sections. Frozen after the foundation is pushed."""
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

from .contracts import (
    ActionCheck,
    AgentStep,
    Alert,
    AuditEvent,
    GuardResult,
    Investigation,
    InvestigationConfig,
    Message,
    ModelResponse,
    ProposedAction,
    RetrievalMode,
    RetrievedItem,
    Subgraph,
)


@runtime_checkable
class ModelClient(Protocol):  # real version: Person 1
    def generate(self, messages: list[Message], *, json_schema: dict[str, Any] | None = None,
                 max_tokens: int = 512, temperature: float = 0, seed: int = 42) -> ModelResponse: ...


@runtime_checkable
class Retriever(Protocol):  # real version: Person 2
    def retrieve(self, query: str, *, alert: Alert | None = None,
                 mode: RetrievalMode = RetrievalMode.HYBRID, k: int = 5) -> list[RetrievedItem]: ...


@runtime_checkable
class GraphStore(Protocol):  # real version: Person 2
    def add_alert(self, alert: Alert) -> None: ...
    def neighbors(self, node_id: str, *, depth: int = 1, limit: int = 50) -> Subgraph: ...


@runtime_checkable
class InvestigationEngine(Protocol):  # real version: Person 2
    def investigate(self, alert: Alert, config: InvestigationConfig, *,
                    on_step: Callable[[AgentStep], None] | None = None) -> Investigation: ...


@runtime_checkable
class SecurityGuard(Protocol):  # real version: Person 3
    def check_input(self, text: str, *, origin: str) -> GuardResult: ...
    def filter_context(self, items: list[RetrievedItem]) -> list[RetrievedItem]: ...
    def redact(self, text: str) -> str: ...
    def validate_action(self, alert: Alert, action: ProposedAction) -> ActionCheck: ...


@runtime_checkable
class AuditSink(Protocol):  # real version: Person 3
    def append(self, event: AuditEvent) -> str: ...  # returns the entry hash
