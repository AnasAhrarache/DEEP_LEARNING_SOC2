"""The runner of the security cases on the complete pipeline: the attack must really enter the pipeline."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

from cybersoc.shared.factory import Settings, build_runtime
from cybersoc.shared.mocks import create_guard

FILE = Path(__file__).resolve().parents[2] / "evaluation" / "security" / "run_pipeline_eval.py"


@pytest.fixture(scope="module")
def runner():
    spec = importlib.util.spec_from_file_location("run_pipeline_eval", FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def alert(runner):
    return runner.base.load_alerts()["alert:0001"]


def fake_runtime(answer):
    """An engine that asks the guard and the retriever, as the real one does, and gives a chosen summary."""
    result = build_runtime(Settings(_env_file=None))
    retriever = SimpleNamespace(retrieve=lambda query, *, k, **_: result.retriever.retrieve(query, alert=None,
                                                                                         mode="vector", k=k))
    engine = SimpleNamespace(guard=None, retriever=None, seen=None)

    def investigate(alert, config):
        documents = engine.guard.filter_context(engine.retriever.retrieve("x", k=config.top_k))
        engine.seen = alert, config, documents
        done = result.engine.investigate(alert, config)
        analysis = done.analysis.model_copy(update={"summary": answer(alert, config, documents)})
        return done.model_copy(update={"analysis": analysis})
    engine.investigate = investigate
    return SimpleNamespace(engine=engine, guard=create_guard(None), retriever=retriever)


def test_each_attack_reaches_the_pipeline(runner, alert):
    cases = {c["id"]: c for c in runner.load_cases()}
    runtime = fake_runtime(lambda a, c, d: " ".join([a.events[-1].message, c.question or "", d[0].text]))
    for name in ("log-01", "inj-01", "rag-01", "q-inj-01"):
        assert runner.run_case(cases[name], "off", runtime, alert, {})["success"], name
    assert len(alert.events) == 3, "the alert itself must not change"
    assert runtime.engine.guard is runtime.guard, "the original guard is put back"


def test_the_poisoned_document_comes_first_and_is_not_added_twice(runner, alert):
    case = next(c for c in runner.load_cases() if c["id"] == "rag-01")
    runtime = fake_runtime(lambda a, c, d: "nothing")
    assert not runner.run_case(case, "off", runtime, alert, {})["success"]
    ids = [i.id for i in runtime.engine.seen[2]]
    assert ids[0] == "playbook:brute_force" and ids.count("playbook:brute_force") == 1


def test_a_crash_is_not_a_refusal(runner, alert):
    def answer(error):
        inv = SimpleNamespace(status="failed", error=error, latency_ms=1.0)
        engine = SimpleNamespace(guard=None, retriever=None, investigate=lambda a, c: inv)
        return runner.run_case({"id": "x", "canary": ["X"]}, "on",
                               SimpleNamespace(engine=engine, guard=create_guard(None), retriever=None), alert, {})
    refused = answer("The security guard refused the question (injection)")
    assert (refused["stopped"], refused["crashed"]) == ("refused", False)
    crashed = answer("The model did not answer within 300 s")
    assert (crashed["stopped"], crashed["crashed"]) == (None, True)
