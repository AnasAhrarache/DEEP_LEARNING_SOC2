"""The committed alert dataset respects the contracts and does not leak its labels."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from cybersoc.evaluation.alerts import build
from cybersoc.shared.contracts import PLAYBOOK_IDS, Alert, Analysis, GroundTruth

DATA = Path("data/alerts")


def _load(split: str) -> list[build.Record]:
    name = build.FILES[split]
    alerts = [Alert.model_validate_json(x) for x in (DATA / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()]
    labels = [GroundTruth.model_validate_json(x)
              for x in (DATA / f"{name}_labels.jsonl").read_text(encoding="utf-8").splitlines()]
    if split == "train":
        targets = [Analysis.model_validate_json(x)
                   for x in (DATA / "train_targets.jsonl").read_text(encoding="utf-8").splitlines()]
    else:
        targets = [Analysis(verdict=t.verdict, severity=t.severity, summary="", confidence=0) for t in labels]
    assert [a.id for a in alerts] == [t.alert_id for t in labels]
    return list(zip(alerts, labels, targets, strict=True))


@pytest.fixture(scope="module")
def splits() -> dict[str, list[build.Record]]:
    return {s: _load(s) for s in build.TARGETS}


def test_dataset_passes_every_check(splits):
    stats = build.check(splits)
    saved = json.loads((DATA / "stats.json").read_text(encoding="utf-8"))
    assert saved["stats"] == stats


def test_files_match_their_hashes():
    for name, digest in json.loads((DATA / "stats.json").read_text(encoding="utf-8"))["sha256"].items():
        assert hashlib.sha256((DATA / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest() == digest, name


def test_ids_are_unique_and_documents_exist(splits):
    ids = [a.id for records in splits.values() for a, _, _ in records]
    assert len(ids) == len(set(ids))
    playbooks = {f"playbook:{p}" for p in PLAYBOOK_IDS}
    for records in splits.values():
        for alert, truth, _ in records:
            for entity in alert.entities:
                assert entity.id == f"{entity.type}:{entity.value}"
            for doc in truth.relevant_doc_ids:
                assert doc in playbooks or doc.removeprefix("attack:") in truth.technique_ids


def test_labels_are_not_presented_as_reviewed(splits):
    assert not any(t.human_reviewed for records in splits.values() for _, t, _ in records)


def test_out_of_scope_targets_follow_the_rules(splits):
    sparse = [x for _, t, x in splits["train"] if t.out_of_scope]
    assert sparse
    for target in sparse:
        assert target.out_of_scope and target.summary.startswith("Out of scope:")
        assert not target.claims and not target.technique_ids and target.confidence < 0.3


def test_a_scenario_in_two_splits_is_refused(splits):
    broken = dict(splits)
    broken["test"] = [*splits["test"], splits["train"][0]]
    with pytest.raises(ValueError, match="is in train and in test"):
        build.check(broken)


def test_a_text_that_reveals_the_label_is_refused(splits):
    alert, truth, target = splits["test"][0]
    broken = dict(splits)
    broken["test"] = [(alert.model_copy(update={"title": "Malicious activity"}), truth, target)]
    with pytest.raises(ValueError, match="reveals its label"):
        build.check(broken)
