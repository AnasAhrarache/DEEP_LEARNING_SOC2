"""The pipeline runner on mocks, the raw files, the report and the tracking. All output goes to a temporary folder."""
import importlib.util
import json

import pytest

from cybersoc.evaluation import report
from cybersoc.evaluation.plan import BY_ID, EXPERIMENTS, GROUPS, PAIRS
from cybersoc.evaluation.raw import RAW, ROOT, RawError, RawFile, load_split, mark_not_run, read_rows
from cybersoc.llmops.tracking import track
from cybersoc.shared.contracts import Analysis, ExperimentResult
from cybersoc.shared.factory import Settings


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "experiments" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = load_script("run_pipeline")


@pytest.fixture
def mocks():
    return Settings(_env_file=None, **{f"{b}_backend": "mock" for b in runner.BACKENDS})


# ---------- the runner ----------
def test_all_pipeline_experiments_run_on_mocks(tmp_path, mocks):
    for id_ in runner.IDS:
        raw = runner.run(id_, mocks, tmp_path)
        assert raw.finished
        assert len(raw.of_kind("investigation")) == 55
        assert raw.meta["backends"] == dict.fromkeys(runner.BACKENDS, "mock")
        config = raw.of_kind("investigation")[0]["investigation"]["config"]
        assert (config["retrieval_mode"], config["agent_mode"]) == (BY_ID[id_].config["retrieval_mode"],
                                                                    BY_ID[id_].config["agent_mode"])
    with pytest.raises(RawError, match="mock"):
        report.load(BY_ID["R1"], tmp_path)


@pytest.mark.parametrize("name", ["model", "retriever", "graph", "engine", "guard", "audit"])
def test_one_mock_is_enough_to_refuse_results(name):
    settings = Settings(_env_file=None, **{f"{b}_backend": "mock" if b == name else "real" for b in runner.BACKENDS})
    before = set(RAW.glob("*")) if RAW.exists() else set()
    with pytest.raises(SystemExit, match="Refused"):
        runner.run("R1", settings, RAW)
    with pytest.raises(SystemExit, match="Refused"):
        runner.run("R1", settings, RAW / ".." / "raw" / "sub")
    assert (set(RAW.glob("*")) if RAW.exists() else set()) == before


def test_a_stopped_run_resumes_where_it_was(tmp_path, mocks, monkeypatch):
    real, calls = runner.build_runtime, []

    def breaks_after(count):
        def build(settings):
            runtime = real(settings)
            investigate = runtime.engine.investigate

            def limited(alert, config):
                if len(calls) == count:
                    raise KeyboardInterrupt
                calls.append(alert.id)
                return investigate(alert, config)
            runtime.engine.investigate = limited
            return runtime
        return build
    monkeypatch.setattr(runner, "build_runtime", breaks_after(20))
    with pytest.raises(KeyboardInterrupt):
        runner.run("R4", mocks, tmp_path)
    assert len(read_rows(tmp_path / "R4.jsonl")) == 21
    monkeypatch.setattr(runner, "build_runtime", breaks_after(1000))
    assert runner.run("R4", mocks, tmp_path).finished
    assert len(calls) == len(set(calls)) == 55


def test_the_runner_stops_when_everything_fails_and_can_retry(tmp_path, mocks, monkeypatch):
    real = runner.build_runtime

    def broken(settings):
        runtime = real(settings)
        runtime.model.generate = lambda *a, **k: 1 / 0
        return runtime
    monkeypatch.setattr(runner, "build_runtime", broken)
    with pytest.raises(RawError, match="in a row"):
        runner.run("R2", mocks, tmp_path)
    monkeypatch.setattr(runner, "build_runtime", real)
    raw = runner.run("R2", mocks, tmp_path, retry_failed=True)
    assert raw.finished and raw.rows[-1]["failed"] == 0
    assert len(raw.done("investigation", "alert_id")) == 55


# ---------- raw files ----------
def test_raw_file_survives_a_cut_line_and_refuses_another_setup(tmp_path):
    path = tmp_path / "X.jsonl"
    raw = RawFile(path, {"experiment_id": "X", "config": {"a": 1}})
    raw.add("prediction", alert_id="one", text="é")
    with path.open("ab") as f:
        f.write(b'{"kind": "predic')
    again = RawFile(path, {"experiment_id": "X", "config": {"a": 1}})
    assert again.done("prediction", "alert_id") == {"one"}
    again.add("prediction", alert_id="two")
    assert [r.get("alert_id") for r in read_rows(path)] == [None, "one", "two"]
    with pytest.raises(RawError, match="different config"):
        RawFile(path, {"experiment_id": "X", "config": {"a": 2}})
    path.write_bytes(path.read_bytes().replace(b'"one"', b'"one'))
    with pytest.raises(RawError, match="damaged"):
        read_rows(path)


# ---------- report ----------
def fake_run(folder, id_, right, split="test", seconds=2.0):
    """A run where the first `right` alerts get their label back and the others an invalid answer."""
    alerts, truth, dataset = load_split(split)
    plan = BY_ID[id_]
    raw = RawFile(folder / f"{id_}.jsonl", {"experiment_id": id_, "split": split, "dataset": dataset,
                                            "config": plan.config, "hardware": plan.where, "prompt": "test"})
    for number, alert in enumerate(alerts):
        t = truth[alert.id]
        good = Analysis(verdict=t.verdict, severity=t.severity, technique_ids=t.technique_ids, summary="s",
                        evidence_ids=t.evidence_ids, confidence=1, out_of_scope=t.out_of_scope)
        raw.add("prediction", alert_id=alert.id, text=good.model_dump_json() if number < right else "no")
    for repeat in range(3):
        for alert in alerts[:3]:
            raw.add("speed", item=alert.id, repeat=repeat, latency_ms=seconds * 1000, ttft_ms=90,
                    completion_tokens=100)
    raw.finish(peak_gpu_mb=4000)


def test_report_without_any_run_lists_everything_as_not_run(tmp_path):
    summary = report.build(tmp_path, tracking=False)
    assert [r.experiment_id for r in summary] == [e.id for e in EXPERIMENTS]
    assert all(r.status == "not_run" and r.reason and not r.metrics for r in summary)
    assert not list((tmp_path / "charts").glob("*.png"))
    assert json.loads((tmp_path / "model_choice.json").read_text())["status"] == "not_decided"


def test_report_from_raw_files(tmp_path):
    raw = tmp_path / "raw"
    for id_, right in (("M1", 30), ("M2", 25), ("M3", 55), ("M4", 50)):
        fake_run(raw, id_, right)
        fake_run(raw / "validation", id_, {"M4": 55}.get(id_, 20), split="validation")
    for batch in (1, 4, 8):
        fake_run(raw, f"S1-hf-b{batch}", 0)
        fake_run(raw, f"S1-vllm-b{batch}", 0, seconds=1 / batch)
    mark_not_run(raw, ["S2-flash"], "Not supported by this card")
    RawFile(raw / "K1.jsonl", {"experiment_id": "K1", "split": "test"}).add("speed", item="x")
    (raw / "train_qwen.json").write_text(json.dumps(
        {"label": "Qwen3-4B", "history": [{"step": s, "loss": 2 / s} for s in range(1, 20)]}))

    report.build(tmp_path, tracking=False)
    results = {r["experiment_id"]: ExperimentResult(**r) for r in json.loads((tmp_path / "summary.json").read_text())}
    assert results["M3"].metrics["accuracy"].value == 1
    assert results["M1"].metrics["valid_json_rate"].value == pytest.approx(30 / 55)
    assert results["M1"].metrics["tokens_per_s"].value == 50
    assert results["S2-flash"].reason == "Not supported by this card"
    assert "not finished" in results["K1"].reason
    choice = json.loads((tmp_path / "model_choice.json").read_text())
    assert choice["choice"] == "M4"  # the best on validation, although M3 is better on test
    pairs = {(c["first"], c["second"]): c for c in json.loads((tmp_path / "comparisons.json").read_text())}
    assert pairs["M1", "M3"]["metrics"]["macro_f1"]["supported"]
    assert "| M3 | Qwen3-4B, fine-tuned, INT4 | 55 | 1.000" in (tmp_path / "tables" / "fine_tuning.md").read_text()
    assert {p.stem for p in (tmp_path / "charts").glob("*.png")} == {"model", "fine_tuning", "serving", "training_loss"}

    first = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    report.build(tmp_path, tracking=False)
    assert first == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}  # always the same output


def test_plan_is_consistent():
    assert len(BY_ID) == len(EXPERIMENTS)
    assert {i for _, ids in GROUPS.values() for i in ids} == BY_ID.keys()
    for first, second, _ in PAIRS:
        assert BY_ID[first].where == BY_ID[second].where


# ---------- tracking ----------
def test_tracking_records_once_and_never_blocks(tmp_path):
    file = tmp_path / "a.txt"
    file.write_text("x")
    args = {"params": {"model": "m"}, "metrics": {"accuracy": 0.5}, "versions": {"prompt": "v1", "dataset": None},
            "files": [file], "store": tmp_path / "mlruns", "fallback": tmp_path / "f.jsonl"}
    assert track("M1", key="abc", **args) == "mlflow"
    assert track("M1", key="abc", **args) == "exists"
    assert not (tmp_path / "f.jsonl").exists()
    (tmp_path / "blocked").write_text("a file where MLflow wants a folder")
    assert track("M1", **args | {"store": tmp_path / "blocked"}) == "file"
    assert json.loads((tmp_path / "f.jsonl").read_text())["tags"] == {"prompt": "v1"}
    assert track("M1", **args | {"store": tmp_path / "blocked", "fallback": tmp_path / "blocked" / "x"}) == "none"
