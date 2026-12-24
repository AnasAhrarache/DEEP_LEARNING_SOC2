"""Round-trip and validation tests for all contracts and sample data files."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybersoc.shared.contracts import (
    Alert,
    Analysis,
    AuditEvent,
    ExperimentResult,
    GroundTruth,
    GuardResult,
    InvestigationConfig,
    ModelResponse,
    RetrievedItem,
    Severity,
    Verdict,
)

SAMPLES = Path(__file__).parent.parent.parent / "data" / "samples"


# ---------- Round-trip tests ----------

def test_alert_roundtrip():
    alert = Alert(
        id="alert:0001",
        timestamp="2024-01-01T00:00:00Z",
        source="test",
        title="Test",
        description="desc",
    )
    assert Alert.model_validate_json(alert.model_dump_json()) == alert


def test_investigation_config_defaults():
    cfg = InvestigationConfig()
    assert cfg.top_k == 5
    assert cfg.temperature == 0
    assert cfg.seed == 42


def test_investigation_config_question_is_optional_and_limited():
    assert InvestigationConfig().question is None
    cfg = InvestigationConfig(question="q" * 1000)
    assert InvestigationConfig.model_validate_json(cfg.model_dump_json()) == cfg
    with pytest.raises(ValidationError):
        InvestigationConfig(question="q" * 1001)


def test_model_response_roundtrip():
    r = ModelResponse(text="hello", model="mock")
    assert ModelResponse.model_validate_json(r.model_dump_json()) == r


def test_analysis_confidence_bounds():
    with pytest.raises(Exception):
        Analysis(verdict=Verdict.BENIGN, severity=Severity.LOW,
                 summary="x", confidence=1.5, out_of_scope=False)


def test_retrieved_item_roundtrip():
    item = RetrievedItem(id="attack:T1110", kind="attack", title="Brute Force",
                         text="desc", score=0.9, source="mitre_attack")
    assert RetrievedItem.model_validate_json(item.model_dump_json()) == item


def test_guard_result_roundtrip():
    r = GuardResult(allowed=True, text="clean")
    assert GuardResult.model_validate_json(r.model_dump_json()) == r


def test_audit_event_roundtrip():
    e = AuditEvent(event_type="prompt", actor="test", payload={"k": "v"})
    assert AuditEvent.model_validate_json(e.model_dump_json()) == e


def test_extra_fields_forbidden():
    with pytest.raises(Exception):
        Alert(id="alert:0001", timestamp="2024-01-01T00:00:00Z", source="x",
              title="x", description="x", unknown_field="bad")


# ---------- Sample file tests ----------

def test_alerts_jsonl_valid():
    path = SAMPLES / "alerts.jsonl"
    alerts = [Alert.model_validate_json(line) for line in path.read_text().splitlines() if line.strip()]
    assert len(alerts) == 11
    for alert in alerts:
        assert alert.id.startswith("alert:")
        for event in alert.events:
            num = alert.id.split(":")[1]
            assert event.id.startswith(f"evt:{num}-"), f"Bad event id {event.id} in {alert.id}"


def test_labels_jsonl_valid():
    path = SAMPLES / "labels.jsonl"
    labels = [GroundTruth.model_validate_json(line)
              for line in path.read_text().splitlines() if line.strip()]
    assert len(labels) == 11


def test_sample_alert_json_valid():
    path = SAMPLES / "sample_alert.json"
    alert = Alert.model_validate_json(path.read_text())
    assert alert.id == "alert:0001"


def test_knowledge_jsonl_valid():
    path = SAMPLES / "knowledge.jsonl"
    items = [RetrievedItem.model_validate_json(line)
             for line in path.read_text().splitlines() if line.strip()]
    assert len(items) >= 1


def test_results_summary_json_valid():
    path = SAMPLES / "results_summary.json"
    results = [ExperimentResult.model_validate(r) for r in json.loads(path.read_text())]
    assert len(results) >= 1
    for r in results:
        assert r.label.startswith("SAMPLE"), f"Label {r.label!r} must start with SAMPLE"


def test_alerts_and_labels_match():
    alerts_path = SAMPLES / "alerts.jsonl"
    labels_path = SAMPLES / "labels.jsonl"
    alert_ids = {Alert.model_validate_json(line).id
                 for line in alerts_path.read_text().splitlines() if line.strip()}
    label_ids = {GroundTruth.model_validate_json(line).alert_id
                 for line in labels_path.read_text().splitlines() if line.strip()}
    assert alert_ids == label_ids
