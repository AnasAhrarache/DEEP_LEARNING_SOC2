"""Make every table and chart again from the raw files: python -m cybersoc.evaluation.report

    results/raw/*.jsonl          ->  results/summary.json, comparisons.json, tables/*.md, charts/*.png
    results/raw/validation/      ->  results/model_choice.json (the test set never chooses the model)
"""
from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cybersoc.llmops.tracking import track
from cybersoc.shared.contracts import ExperimentResult, Investigation, MetricValue

from . import metrics as m
from .plan import BY_ID, EXPERIMENTS, GROUPS, PAIRS, Experiment
from .raw import RESULTS, RawError, file_hash, load_split, read_rows

SELECTION = ("M1", "M2", "M3", "M4")
QUALITY_COLUMNS = ("accuracy", "macro_f1", "precision", "recall", "severity_accuracy", "technique_accuracy",
                   "valid_json_rate", "faithfulness", "hallucination_rate", "out_of_scope_recognised",
                   "wrong_out_of_scope_rate")
SPEED_COLUMNS = ("ttft_ms", "tokens_per_s", "latency_ms", "peak_gpu_mb")
PIPELINE_COLUMNS = ("accuracy", "macro_f1", "technique_accuracy", "out_of_scope_recognised",
                    "wrong_out_of_scope_rate", "faithfulness", "hallucination_rate", "recall_at_k",
                    "mrr", "action_correctness", "tool_failure_rate", "latency_ms")
COLUMNS = {"kv_cache": SPEED_COLUMNS, "serving": SPEED_COLUMNS, "attention": SPEED_COLUMNS,
           "retrieval": PIPELINE_COLUMNS, "agents": PIPELINE_COLUMNS}
COMPARED = ("accuracy", "macro_f1", "technique_accuracy", "valid_json_rate", "faithfulness", "hallucination_rate",
            "recall_at_k", "mrr", "action_correctness")
NAMES = {"macro_f1": "Macro F1", "valid_json_rate": "Valid JSON", "ttft_ms": "Time to first token",
         "tokens_per_s": "Speed", "latency_ms": "Latency", "peak_gpu_mb": "Peak GPU memory",
         "recall_at_k": "Recall@k", "mrr": "MRR", "action_correctness": "SOC action correct",
         "out_of_scope_recognised": "Out of scope recognised", "wrong_out_of_scope_rate": "Wrongly out of scope"}


def name_of(metric: str) -> str:
    return NAMES.get(metric, metric.replace("_", " ").capitalize())


@dataclass
class Loaded:
    result: ExperimentResult
    rows: list[m.Row] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)


def load(plan: Experiment, folder: Path) -> Loaded:
    """Read the raw file of one experiment and measure it, or say why there is no result."""
    path = folder / f"{plan.id}.jsonl"
    common = {"experiment_id": plan.id, "comparison": plan.comparison, "label": plan.label}

    def not_run(reason: str) -> Loaded:
        return Loaded(ExperimentResult(**common, status="not_run", reason=reason, config=plan.config))

    why = folder / f"{plan.id}.not_run.json"  # written when a run fails
    failure = json.loads(why.read_text(encoding="utf-8"))["reason"] if why.exists() else ""
    if not path.exists():
        return not_run(failure or plan.reason)
    raw = read_rows(path)
    if not raw:
        return not_run("The raw file is empty")
    meta = raw[0]
    if "mock" in (meta.get("backends") or {}).values():
        raise RawError(f"{path} was made with a mock. Mock output is never a result: remove it.")
    if raw[-1]["kind"] != "end":
        return not_run(failure or f"The run is not finished ({len(raw) - 1} rows saved)")
    alerts, truth, dataset = load_split(meta["split"])
    if meta["dataset"] != dataset:
        return not_run("The dataset changed after this run: run it again")
    by_id = {a.id: a for a in alerts}
    values: dict[str, MetricValue] = {}
    rows: list[m.Row] = []
    predictions = {r["alert_id"]: r for r in raw if r["kind"] == "prediction"}
    investigations = {r["alert_id"]: r for r in raw if r["kind"] == "investigation"}  # after a retry the last one counts
    speed = [r for r in raw if r["kind"] == "speed"]
    answered = predictions or investigations
    if answered and answered.keys() != by_id.keys():
        return not_run(f"The run covers only {len(answered)} of {len(by_id)} alerts")
    if predictions:
        rows = [m.make_row(by_id[i], truth[i], m.parse_analysis(r["text"])) for i, r in predictions.items()]
        values = m.measure(rows, m.QUALITY)
    elif investigations:
        rows = [m.make_pipeline_row(by_id[i], truth[i], Investigation(**r["investigation"]))
                for i, r in investigations.items()]
        values = m.measure(rows, m.QUALITY | m.PIPELINE)
        values.pop("valid_json_rate", None)  # here an answer is None when the investigation failed, whatever the cause
        values["failed_rate"] = MetricValue(value=sum(r.analysis is None for r in rows) / len(rows))
    if speed:
        values |= m.measure(m.speed_groups(speed), m.SPEED)
    if raw[-1].get("peak_gpu_mb") is not None:
        values["peak_gpu_mb"] = MetricValue(value=raw[-1]["peak_gpu_mb"], unit="MB")
    n = len(rows) or len({r["item"] for r in speed})
    extra = {k: meta[k] for k in ("versions", "backends", "prompt", "dataset", "adapter", "split") if meta.get(k)}
    result = ExperimentResult(**common, status="completed", n=n, config=meta["config"] | extra, metrics=values,
                              hardware=meta["hardware"], git_commit=meta["git_commit"], raw_file=f"results/raw/{path.name}")
    return Loaded(result, rows, meta)


# ---------- comparisons and choice of the model ----------
def comparisons(loaded: dict[str, Loaded]) -> list[dict[str, Any]]:
    found = []
    for first, second, question in PAIRS:
        a, b = loaded[first], loaded[second]
        if not (a.rows and b.rows):
            continue
        if a.result.hardware != b.result.hardware:
            raise RawError(f"{first} and {second} did not run on the same hardware, so they cannot be compared")
        found.append({"first": first, "second": second, "question": question,
                      "metrics": m.compare(a.rows, b.rows, COMPARED)})
    return found


def choose_model(folder: Path) -> dict[str, Any]:
    """The best macro F1 on the validation set, then the best rate of valid JSON."""
    loaded = {id_: load(BY_ID[id_], folder) for id_ in SELECTION}
    missing = [id_ for id_, x in loaded.items() if x.result.status != "completed"]
    if missing:
        return {"status": "not_decided", "reason": f"No validation run for {', '.join(missing)}"}
    if any(x.meta["split"] != "validation" for x in loaded.values()):
        raise RawError(f"{folder} must only hold runs on the validation set")
    scores = {id_: {k: x.result.metrics[k].model_dump(exclude_none=True) for k in ("macro_f1", "valid_json_rate")}
              for id_, x in loaded.items()}
    order = sorted(SELECTION, key=lambda i: (-scores[i]["macro_f1"]["value"], -scores[i]["valid_json_rate"]["value"]))
    against = {i: m.compare(loaded[i].rows, loaded[order[0]].rows, ["macro_f1"])["macro_f1"] for i in order[1:]}
    return {"status": "decided", "choice": order[0], "label": BY_ID[order[0]].label, "split": "validation",
            "rule": "highest macro F1, then highest rate of valid JSON", "scores": scores, "difference_with": against}


# ---------- tables ----------
def show(value: MetricValue | None) -> str:
    if value is None:
        return "n/a"
    digits = 3 if not value.unit else 0 if value.unit == "MB" or abs(value.value) >= 100 else 1
    text = f"{value.value:,.{digits}f}"
    if value.ci_low is not None and value.ci_high is not None:
        text += f" [{value.ci_low:,.{digits}f}, {value.ci_high:,.{digits}f}]"
    return text


def table(title: str, ids: Sequence[str], columns: Sequence[str], loaded: dict[str, Loaded]) -> str:
    done = [loaded[i].result for i in ids if loaded[i].result.status == "completed"]
    columns = [c for c in columns if any(c in r.metrics for r in done)]
    lines = [f"# {title}", "", "Generated by `python -m cybersoc.evaluation.report`. Do not edit by hand.", ""]
    if done:
        units = {c: next(r.metrics[c].unit for r in done if c in r.metrics) for c in columns}
        head = [f"{name_of(c)}{f' ({units[c]})' if units[c] else ''}" for c in columns]
        lines += ["Values with their 95% bootstrap interval in brackets.", "",
                  "| ID | Setup | n | " + " | ".join(head) + " |", "|---|---|---|" + "---|" * len(columns)]
        lines += [f"| {r.experiment_id} | {r.label} | {r.n} | " + " | ".join(show(r.metrics.get(c)) for c in columns)
                  + " |" for r in done]
        lines += ["", "Hardware: " + "; ".join(sorted({r.hardware for r in done})) + "."]
    waiting = [loaded[i].result for i in ids if loaded[i].result.status == "not_run"]
    if waiting:
        lines += ["", "| Not run | Setup | Reason |", "|---|---|---|"]
        lines += [f"| {r.experiment_id} | {r.label} | {r.reason} |" for r in waiting]
    return "\n".join(lines) + "\n"


def comparison_table(found: list[dict[str, Any]]) -> str:
    lines = ["# Differences between two runs", "", "Generated by `python -m cybersoc.evaluation.report`.", "",
             "Second run minus first run on the same alerts, with a paired 95% bootstrap interval. "
             "When the interval contains 0, the data do not support a difference.", ""]
    if not found:
        return "\n".join([*lines, "No pair of runs is complete yet."]) + "\n"
    lines += ["| Question | Runs | Metric | Difference | 95% interval | Supported |", "|---|---|---|---|---|---|"]
    for c in found:
        lines += [f"| {c['question']} | {c['second']} - {c['first']} | {name_of(k)} | {v['difference']:+.3f} "
                  f"| [{v['ci_low']:+.3f}, {v['ci_high']:+.3f}] | {'yes' if v['supported'] else 'no'} |"
                  for k, v in c["metrics"].items()]
    return "\n".join(lines) + "\n"


# ---------- the command ----------
def _write(path: Path, content: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = content if isinstance(content, str) else json.dumps(content, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def build(results: Path = RESULTS, *, tracking: bool = True) -> list[ExperimentResult]:
    from . import charts

    raw = results / "raw"
    loaded = {e.id: load(e, raw) for e in EXPERIMENTS}
    summary = [x.result for x in loaded.values()]
    found = comparisons(loaded)
    _write(results / "summary.json", [r.model_dump(mode="json") for r in summary])
    _write(results / "comparisons.json", found)
    _write(results / "model_choice.json", choose_model(raw / "validation"))
    for key, (title, ids) in GROUPS.items():
        _write(results / "tables" / f"{key}.md",
               table(title, ids, COLUMNS.get(key, QUALITY_COLUMNS + SPEED_COLUMNS), loaded))
    _write(results / "tables" / "differences.md", comparison_table(found))
    charts.draw_all({k: x.result for k, x in loaded.items()}, raw, results / "charts")
    if tracking:
        for x in loaded.values():
            if x.result.status == "completed":
                _track(x, raw)
        for path in sorted(raw.glob("train_*.json")):
            _track_training(path)
    return summary


def _track_training(path: Path) -> None:
    run = json.loads(path.read_text(encoding="utf-8"))
    track(path.stem, params=run["config"] | {"seed": run["seed"]}, files=[path], key=file_hash(path),
          metrics={"final_loss": run["history"][-1]["loss"], "peak_gpu_mb": run["peak_gpu_mb"],
                   "seconds": run["seconds"]},
          versions={k: run[k] for k in ("model", "adapter", "dataset", "prompt", "git_commit", "versions")})


def _track(x: Loaded, raw: Path) -> None:
    path = raw / f"{x.result.experiment_id}.jsonl"
    versions = {k: x.meta.get(k) for k in ("prompt", "dataset", "adapter", "versions", "backends", "git_commit",
                                           "hardware", "split")}
    track(x.result.experiment_id, params=x.result.config, metrics={k: v.value for k, v in x.result.metrics.items()},
          versions=versions | {"model": x.meta["config"].get("model")}, files=[path], key=file_hash(path))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--results", type=Path, default=RESULTS)
    parser.add_argument("--no-mlflow", action="store_true")
    args = parser.parse_args()
    summary = build(args.results, tracking=not args.no_mlflow)
    done = [r.experiment_id for r in summary if r.status == "completed"]
    print(f"{len(done)} of {len(summary)} experiments have a result: {', '.join(done) or 'none yet'}")


if __name__ == "__main__":
    main()
