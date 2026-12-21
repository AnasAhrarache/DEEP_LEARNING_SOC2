"""Run all 11 sample alerts through build_runtime() with mock backends."""
from __future__ import annotations

from pathlib import Path

import pytest

from cybersoc.shared.contracts import ActionType, Alert, GroundTruth, InvestigationConfig, Severity, Verdict
from cybersoc.shared.factory import Settings, build_runtime

SAMPLES = Path(__file__).parent.parent.parent / "data" / "samples"


def _load_alerts() -> list[Alert]:
    return [Alert.model_validate_json(line)
            for line in (SAMPLES / "alerts.jsonl").read_text().splitlines() if line.strip()]


def _load_labels() -> dict[str, GroundTruth]:
    return {
        gt.alert_id: gt
        for line in (SAMPLES / "labels.jsonl").read_text().splitlines()
        if line.strip()
        for gt in [GroundTruth.model_validate_json(line)]
    }


@pytest.fixture(scope="module")
def runtime():
    return build_runtime(Settings())


@pytest.fixture(scope="module")
def all_alerts():
    return _load_alerts()


@pytest.fixture(scope="module")
def all_labels():
    return _load_labels()


def test_runtime_builds():
    rt = build_runtime(Settings())
    assert rt.model is not None
    assert rt.retriever is not None
    assert rt.graph is not None
    assert rt.guard is not None
    assert rt.audit is not None
    assert rt.engine is not None


@pytest.mark.parametrize("alert", _load_alerts(), ids=lambda a: a.id)
def test_all_alerts_complete(alert: Alert, runtime):
    cfg = InvestigationConfig()
    steps = []
    inv = runtime.engine.investigate(alert, cfg, on_step=steps.append)
    assert inv.alert_id == alert.id
    assert inv.status in ("awaiting_approval", "completed", "failed")
    assert len(steps) >= 1


def test_out_of_scope_alert_handled(runtime):
    alerts = _load_alerts()
    labels = _load_labels()
    oos_alerts = [a for a in alerts if labels.get(a.id, None) and labels[a.id].out_of_scope]
    assert len(oos_alerts) == 1, "Expected exactly one out-of-scope alert"
    alert = oos_alerts[0]
    inv = runtime.engine.investigate(alert, InvestigationConfig())
    if inv.analysis:
        assert inv.analysis.out_of_scope is True
        assert inv.analysis.verdict == Verdict.BENIGN
        assert inv.analysis.severity == Severity.LOW
    for action in inv.actions:
        assert action.type in (ActionType.CREATE_TICKET, ActionType.NO_ACTION)


def test_no_investigation_raises(runtime, all_alerts):
    """Engine must never raise — it must return status=failed on error."""
    for alert in all_alerts:
        try:
            inv = runtime.engine.investigate(alert, InvestigationConfig())
            assert inv.status in ("awaiting_approval", "completed", "failed")
        except Exception as exc:
            pytest.fail(f"Engine raised {exc!r} for {alert.id}")
