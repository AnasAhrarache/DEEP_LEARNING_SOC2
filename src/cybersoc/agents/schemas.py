"""What the model must answer in each call. The final result always uses the shared contracts."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from cybersoc.shared.contracts import ActionType, Claim, Severity, Verdict


class TriageOutput(BaseModel):
    reason: str = ""
    verdict: Verdict
    severity: Severity
    out_of_scope: bool = False
    search_terms: list[str] = Field(default_factory=list, json_schema_extra={"maxItems": 5})


class AnalysisOutput(BaseModel):
    """The fields of the Analysis contract. Extra fields of a model are ignored, not an error.

    A server that enforces the schema writes the fields in this order: the evidence comes before the verdict.
    """
    evidence_ids: list[str] = Field(default_factory=list, json_schema_extra={"maxItems": 8})
    claims: list[Claim] = Field(default_factory=list, json_schema_extra={"maxItems": 3})
    summary: str
    technique_ids: list[str] = Field(default_factory=list, json_schema_extra={"maxItems": 4})
    out_of_scope: bool = False
    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0, le=1)


class ActionOutput(BaseModel):
    type: ActionType
    target_id: str | None = None
    reason: str
    source_ids: list[str] = Field(default_factory=list, json_schema_extra={"maxItems": 3})


class ResponseOutput(BaseModel):
    actions: list[ActionOutput] = Field(default_factory=list, json_schema_extra={"minItems": 1, "maxItems": 3})


class SingleOutput(AnalysisOutput):
    actions: list[ActionOutput] = Field(default_factory=list, json_schema_extra={"minItems": 1, "maxItems": 3})


def answer_schema(model: type[BaseModel]) -> dict[str, Any]:
    """The JSON schema sent to the model server, with every field required.

    A field with a default is optional in a normal schema, and a small model then leaves it out: in our first run
    with a real model, no answer cited any evidence. Reading an answer stays tolerant: a missing field is not an error.
    """
    schema = model.model_json_schema()
    for part in (schema, *schema.get("$defs", {}).values()):
        if part.get("type") == "object":
            part["required"] = list(part["properties"])
    return schema
