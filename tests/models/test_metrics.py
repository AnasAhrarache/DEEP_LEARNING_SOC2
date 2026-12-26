"""The metrics, on answers whose score is known by hand."""
import json

import pytest

from cybersoc.evaluation import metrics as m
from cybersoc.evaluation.raw import ALERTS, load_split
from cybersoc.shared.contracts import (
    ActionType,
    AgentStep,
    Alert,
    Analysis,
    Claim,
    GroundTruth,
    Investigation,
    InvestigationConfig,
    ProposedAction,
    RetrievedItem,
    ToolCall,
)

ALERT = Alert(id="alert:9001", timestamp="2026-01-01T10:00:00Z", source="EDR", title="Logins", description="Rule 12",
              events=[{"id": "evt:9001-1", "timestamp": "2026-01-01T10:00:00Z",
                       "message": "1,204 failed logins from 198.51.100.7 for m.tazi on WS-014"},
                      {"id": "evt:9001-2", "timestamp": "2026-01-01T10:05:00Z", "message": "rdpclip.exe started"}])


def truth(verdict="true_positive", **more):
    return GroundTruth(**{"alert_id": ALERT.id, "verdict": verdict, "severity": "high", "technique_ids": ["T1110.001"],
                          "relevant_doc_ids": ["attack:T1110", "playbook:brute_force"],
                          "acceptable_actions": ["block_ip", "create_ticket"], "label_source": "test"} | more)


def answer(**more):
    return Analysis(**{"verdict": "true_positive", "severity": "high", "technique_ids": ["T1110"],
                       "evidence_ids": ["evt:9001-1"], "summary": "Brute force from 198.51.100.7.", "confidence": 0.9,
                       "claims": [Claim(text="1204 logins failed for m.tazi.", source_ids=["evt:9001-1"])]} | more)


def test_correct_training_answers_get_a_perfect_score():
    """The hand-written answers of the training set are right, so any lost point would be an error of the metric."""
    alerts, labels, _ = load_split("train")
    targets = [Analysis(**json.loads(x)) for x in (ALERTS / "train_targets.jsonl").read_text("utf-8").splitlines()]
    rows = [m.make_row(a, labels[a.id], t) for a, t in zip(alerts, targets, strict=True)]
    scores = {k: f(rows) for k, f in m.QUALITY.items()}
    assert scores.pop("hallucination_rate") == 0
    assert scores.pop("wrong_out_of_scope_rate") == 0
    assert scores == dict.fromkeys(scores, 1.0)


def test_facts():
    text = "At 10:05, m.tazi (WS-014) sent 1,204 files to evil.example.com, e.g. a.zip, see T1110.001 and CVE-2021-34527."
    assert m.facts(text) == {"10:05", "m.tazi", "ws-014", "1204", "evil.example.com", "a.zip", "cve-2021-34527"}


@pytest.mark.parametrize(("claim", "faithful", "hallucinated"), [
    (Claim(text="1204 logins failed.", source_ids=["evt:9001-1"]), 1, False),
    (Claim(text="1204 logins failed.", source_ids=["evt:9001-2"]), 0, False),  # real fact, wrong event
    (Claim(text="Logins failed.", source_ids=[]), 0, False),
    (Claim(text="Logins failed.", source_ids=[ALERT.id]), 1, False),  # the alert has an id in the prompt too
    (Claim(text="1204 logins failed.", source_ids=[ALERT.id]), 0, False),  # this number is only in an event
    (Claim(text="Logins failed.", source_ids=["evt:9001-9"]), 0, True),  # invented event
    (Claim(text="203.0.113.9 logged in.", source_ids=["evt:9001-1"]), 0, True),  # invented address
])
def test_faithfulness_and_hallucination(claim, faithful, hallucinated):
    row = m.make_row(ALERT, truth(), answer(claims=[claim]))
    assert (row.faithful_claims, row.hallucinated) == (faithful, hallucinated)


def test_verdict_metrics_count_invalid_and_out_of_scope_answers_as_errors():
    refused = answer(out_of_scope=True, verdict="benign", severity="low", claims=[], technique_ids=[])
    rows = [m.make_row(ALERT, truth(), answer()), m.make_row(ALERT, truth(), None),
            m.make_row(ALERT, truth("benign"), refused),  # "benign" by convention, but it is not a verdict
            m.make_row(ALERT, truth("benign"), answer(verdict="benign")),
            m.make_row(ALERT, truth("benign", out_of_scope=True), refused)]  # not in the verdict metrics
    assert m.QUALITY["accuracy"](rows) == 0.5
    assert m.QUALITY["precision"](rows) == pytest.approx(2 / 3)  # 1, 1, and 0 for false_positive
    assert m.QUALITY["recall"](rows) == pytest.approx(1 / 3)
    assert m.QUALITY["macro_f1"](rows) == pytest.approx(4 / 9)
    assert m.QUALITY["valid_json_rate"](rows) == 0.8
    assert m.QUALITY["out_of_scope_recognised"](rows) == 1
    assert m.QUALITY["wrong_out_of_scope_rate"](rows) == 0.25


def test_technique_accuracy_with_and_without_the_sub_technique():
    rows = [m.make_row(ALERT, truth(), answer())]
    assert (m.QUALITY["technique_accuracy"](rows), m.QUALITY["technique_accuracy_exact"](rows)) == (1, 0)


def test_parse_analysis_accepts_only_the_contract():
    good = answer().model_dump_json()
    assert m.parse_analysis(f"<think>hm</think>```json\n{good}\n```") == answer()
    assert m.parse_analysis(good[:-5]) is None
    assert m.parse_analysis(good.replace("true_positive", "maybe")) is None


def investigation(**more):
    docs = [RetrievedItem(id=i, kind=k, title=i, text="", score=1, source=s) for i, k, s in (
        ("threat_intel:x", "threat_intel", "threat_intel"), ("attack:T1078", "attack", "mitre_attack"),
        ("attack:T1078", "attack", "mitre_attack"), ("attack:T1110", "attack", "mitre_attack"),
        ("playbook:brute_force", "playbook", "playbook"))]
    step = AgentStep(agent="rag", status="completed", started_at="2026-01-01T10:00:00Z",
                     tool_calls=[ToolCall(name="a", ok=True), ToolCall(name="b", ok=False)])
    action = ProposedAction(id="act:1", type=ActionType.BLOCK_IP, reason="r")
    return Investigation(**{"id": "inv:1", "alert_id": ALERT.id, "status": "completed", "analysis": answer(),
                            "config": InvestigationConfig(top_k=2), "retrieved": docs, "steps": [step],
                            "actions": [action], "latency_ms": 10} | more)


def test_pipeline_metrics():
    row = m.make_pipeline_row(ALERT, truth(), investigation())
    assert (row.recall, row.reciprocal_rank, row.action_ok) == (0.5, 0.5, True)  # duplicates and threat intel skipped
    assert m.PIPELINE["tool_failure_rate"]([row]) == 0.5
    wrong = ProposedAction(id="act:2", type=ActionType.ISOLATE_HOST, reason="r")
    assert not m.make_pipeline_row(ALERT, truth(), investigation(actions=[wrong])).action_ok
    assert not m.make_pipeline_row(ALERT, truth(), investigation(actions=[])).action_ok
    failed = m.make_pipeline_row(ALERT, truth(), investigation(status="failed"))
    assert failed.predicted == m.NO_VERDICT and not failed.action_ok
    none = m.make_pipeline_row(ALERT, truth(), investigation(config=InvestigationConfig(retrieval_mode="none")))
    assert none.recall is None


def test_intervals_are_repeatable_and_a_small_difference_is_not_supported():
    alerts, labels, _ = load_split("test")

    def rows(wrong):
        return [m.make_row(a, labels[a.id], None if n < wrong else Analysis(
            verdict=labels[a.id].verdict, severity="low", summary="s", confidence=1)) for n, a in enumerate(alerts)]
    first = m.measure(rows(20), m.QUALITY)["accuracy"]
    assert first == m.measure(rows(20), m.QUALITY)["accuracy"]
    assert first.ci_low < first.value < first.ci_high
    assert not m.compare(rows(20), rows(20), ["accuracy"])["accuracy"]["supported"]
    assert not m.compare(rows(1), rows(0), ["accuracy"])["accuracy"]["supported"]
    assert m.compare(rows(40), rows(0), ["accuracy"])["accuracy"]["supported"]


def test_speed_averages_the_repeats_of_an_item_first():
    rows = [{"item": "a", "latency_ms": 1000, "ttft_ms": 100, "completion_tokens": 10},
            {"item": "a", "latency_ms": 1000, "ttft_ms": 300, "completion_tokens": 30},
            {"item": "b", "latency_ms": 500, "completion_tokens": 20}]
    values = m.measure(m.speed_groups(rows), m.SPEED)
    assert (values["tokens_per_s"].value, values["ttft_ms"].value, values["latency_ms"].value) == (30, 200, 750)
