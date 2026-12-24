"""What the model must answer in each call. The final result always uses the shared contracts."""
from __future__ import annotations

from pydantic import BaseModel, Field

from cybersoc.shared.contracts import ActionType, Claim, Severity, Verdict


class TriageOutput(BaseModel):
    verdict: Verdict
    severity: Severity
    out_of_scope: bool = False
    search_terms: list[str] = Field(default_factory=list)
    reason: str = ""


class AnalysisOutput(BaseModel):
    """The fields of the Analysis contract. Extra fields of a model are ignored, not an error."""
    verdict: Verdict
    severity: Severity
    technique_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    summary: str
    claims: list[Claim] = Field(default_factory=list)
    confidence: float = Field(ge=0, le=1)
    out_of_scope: bool = False


class ActionOutput(BaseModel):
    type: ActionType
    target_id: str | None = None
    reason: str
    source_ids: list[str] = Field(default_factory=list)


class ResponseOutput(BaseModel):
    actions: list[ActionOutput] = Field(default_factory=list)


class SingleOutput(AnalysisOutput):
    actions: list[ActionOutput] = Field(default_factory=list)
