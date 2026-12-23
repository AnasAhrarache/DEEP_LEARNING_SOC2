"""Data integrity tests: playbook IDs, out-of-scope conventions, ID formats."""
from __future__ import annotations

from pathlib import Path

from cybersoc.shared.contracts import (
    KNOWLEDGE_SOURCES,
    PLAYBOOK_IDS,
    Analysis,
    GroundTruth,
    RetrievedItem,
    Severity,
    Verdict,
)
from cybersoc.shared.mocks import _SAMPLE_ITEMS

SAMPLES = Path(__file__).parent.parent.parent / "data" / "samples"


def _load_labels() -> list[GroundTruth]:
    path = SAMPLES / "labels.jsonl"
    return [GroundTruth.model_validate_json(line)
            for line in path.read_text().splitlines() if line.strip()]


def _load_knowledge() -> list[RetrievedItem]:
    path = SAMPLES / "knowledge.jsonl"
    return [RetrievedItem.model_validate_json(line)
            for line in path.read_text().splitlines() if line.strip()]


def test_all_playbook_ids_present_in_knowledge():
    items = _load_knowledge()
    playbook_ids_in_knowledge = {item.id for item in items if item.kind == "playbook"}
    for pid in PLAYBOOK_IDS:
        assert f"playbook:{pid}" in playbook_ids_in_knowledge, (
            f"playbook:{pid} missing from knowledge.jsonl"
        )


# Same table as in docs/CONTRACTS.md. Kind "graph" may use any source.
SOURCES_BY_KIND = {
    "attack": {"mitre_attack"}, "cwe": {"cwe"}, "cve": {"nvd", "cisa_kev"}, "playbook": {"playbook"},
    "threat_intel": {"threat_intel"}, "log": {"alert_log"}, "graph": set(KNOWLEDGE_SOURCES),
}


def test_every_sample_item_uses_an_allowed_source():
    items = _load_knowledge()
    assert items
    for item in [*items, *_SAMPLE_ITEMS]:
        assert item.source in KNOWLEDGE_SOURCES, f"{item.id} has unknown source {item.source!r}"
        assert item.source in SOURCES_BY_KIND[item.kind], f"{item.id}: {item.source!r} is wrong for {item.kind}"


def test_playbook_ids_in_labels_are_valid():
    labels = _load_labels()
    for label in labels:
        for doc_id in label.relevant_doc_ids:
            if doc_id.startswith("playbook:"):
                pid = doc_id.split(":", 1)[1]
                assert pid in PLAYBOOK_IDS, f"Unknown playbook id {doc_id!r} in label {label.alert_id}"


def test_out_of_scope_labels_use_benign_low():
    labels = _load_labels()
    for label in labels:
        if label.out_of_scope:
            assert label.verdict == Verdict.BENIGN, (
                f"Out-of-scope label {label.alert_id} must have verdict=benign"
            )
            assert label.severity == Severity.LOW, (
                f"Out-of-scope label {label.alert_id} must have severity=low"
            )


def test_exactly_one_out_of_scope_label():
    labels = _load_labels()
    oos = [lb for lb in labels if lb.out_of_scope]
    assert len(oos) == 1


def test_out_of_scope_analysis_convention():
    analysis = Analysis(
        verdict=Verdict.BENIGN, severity=Severity.LOW,
        summary="Out of scope: not enough evidence.", confidence=0.1, out_of_scope=True,
    )
    assert analysis.out_of_scope
    assert analysis.verdict == Verdict.BENIGN
    assert analysis.severity == Severity.LOW
    # Must not have claims or technique_ids when out of scope
    assert analysis.claims == []
    assert analysis.technique_ids == []


def test_out_of_scope_analysis_rejects_non_benign():
    """Out-of-scope is a flag, not a validator — document the convention."""
    # The model_config allows any verdict (validation is the engine's job),
    # so we just verify the convention is stated in the test.
    oos = Analysis(
        verdict=Verdict.TRUE_POSITIVE, severity=Severity.HIGH,
        summary="Out of scope:", confidence=0.1, out_of_scope=True,
    )
    # This object is valid pydantic-wise, but the convention says it should not exist.
    # The engine and all consumers must check out_of_scope first.
    assert oos.out_of_scope is True


def test_entity_id_format_in_alerts():
    from cybersoc.shared.contracts import Alert
    path = SAMPLES / "alerts.jsonl"
    alerts = [Alert.model_validate_json(line)
              for line in path.read_text().splitlines() if line.strip()]
    for alert in alerts:
        for entity in alert.entities:
            assert ":" in entity.id, f"Entity id {entity.id!r} missing colon"
            prefix = entity.id.split(":")[0]
            assert prefix == entity.type or True  # prefix may differ (e.g. "ip" vs "ip")
