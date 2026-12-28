#!/usr/bin/env python3
"""Fill the result tables of README.md from the saved results. Nobody types a number of these tables by hand.

    python scripts/report/fill_tables.py            # fill every table (after Part B)
    python scripts/report/fill_tables.py --pending  # empty them again: "waiting for the final experiments"
    python scripts/report/fill_tables.py --check    # fail if a table differs from the results, or if the report is unfinished

A table stands between <!-- table:NAME --> and <!-- /table:NAME -->. Everything between the two lines is replaced.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PENDING = "*Waiting for the final experiments (Part B). This table is filled by `scripts/report/fill_tables.py`.*"
MARKER = re.compile(r"(<!-- table:([a-z_]+) -->\n).*?(<!-- /table:\2 -->)", re.S)
UNFINISHED = re.compile(r"TODO|Waiting for the final experiments", re.I)

NAMES = {
    "accuracy": "Accuracy", "macro_f1": "Macro F1", "precision": "Precision", "recall": "Recall",
    "technique_accuracy": "Technique accuracy", "valid_json_rate": "Valid JSON", "faithfulness": "Faithfulness",
    "hallucination_rate": "Hallucination rate", "out_of_scope_recognised": "Out of scope recognised",
    "wrong_out_of_scope_rate": "Wrongly out of scope", "recall_at_k": "Recall@5", "mrr": "MRR",
    "action_correctness": "SOC action correct", "tool_failure_rate": "Tool-call failures", "ttft_ms": "First token (ms)",
    "tokens_per_s": "Tokens/s", "latency_ms": "Latency (ms)", "peak_gpu_mb": "Peak GPU memory (MB)"}
QUALITY = ["accuracy", "precision", "recall", "macro_f1", "technique_accuracy", "valid_json_rate", "faithfulness",
           "hallucination_rate", "out_of_scope_recognised"]
SPEED = ["ttft_ms", "tokens_per_s", "latency_ms", "peak_gpu_mb"]
PIPELINE = ["accuracy", "macro_f1", "technique_accuracy", "faithfulness", "hallucination_rate", "out_of_scope_recognised",
            "wrong_out_of_scope_rate", "recall_at_k", "mrr", "action_correctness", "tool_failure_rate", "latency_ms"]


def load(path: str) -> Any:
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def rounded(x: float, digits: int = 2, sign: str = "") -> str:
    """0.125 gives 0.13, as in the section documents (Python alone gives 0.12)."""
    value = Decimal(str(round(x, 9))).quantize(Decimal(1).scaleb(-digits), ROUND_HALF_UP)
    return f"{value + 0:{sign}}"


def number(metric: dict[str, Any] | None, name: str) -> str:
    if metric is None:
        return "n/a"
    def show(x: float) -> str:
        if name in ("latency_ms", "ttft_ms", "peak_gpu_mb"):
            return f"{x:,.0f}"
        return f"{x:.1f}" if name == "tokens_per_s" else rounded(x)
    text = show(metric["value"])
    if name not in SPEED and metric.get("ci_low") is not None:
        text += f" [{show(metric['ci_low'])}, {show(metric['ci_high'])}]"
    return text


def table(header: list[str], rows: list[list[str]]) -> str:
    return "\n".join("| " + " | ".join(r) + " |" for r in [header, ["---"] * len(header), *rows])


def experiments(ids: list[str], columns: list[str]) -> str:
    """One experiment per column, because there are more metrics than runs."""
    by_id = {e["experiment_id"]: e for e in load("results/summary.json")}
    found = [by_id[i] for i in ids]
    done = [e for e in found if e["status"] == "completed"]
    parts = []
    if done:
        shown = [c for c in columns if any(c in e["metrics"] for e in done)]
        rows = [["Setup", *(e["label"] for e in done)], ["Alerts or batches", *(str(e["n"]) for e in done)]]
        rows += [[NAMES[c], *(number(e["metrics"].get(c), c) for e in done)] for c in shown]
        parts.append(table(["", *(e["experiment_id"] for e in done)], rows))
        parts.append(f"Hardware: {'; '.join(dict.fromkeys(e['hardware'] for e in done))}.")
    parts += [f"**Not run: {e['experiment_id']}** ({e['label']}). {e['reason']}." for e in found if e["status"] != "completed"]
    return "\n\n".join(parts)


def serving() -> str:
    by_id = {e["experiment_id"]: e for e in load("results/summary.json")}
    rows = []
    for batch in (1, 4, 8):
        ids = [f"S1-hf-b{batch}", f"S1-vllm-b{batch}", f"S1-vllm-b{batch}-prefix"]
        rows.append([str(batch), *(number(by_id[i]["metrics"].get("tokens_per_s"), "tokens_per_s")
                                   if by_id[i]["status"] == "completed" else "not run" for i in ids)])
    return table(["Batch", "Transformers, tokens/s", "vLLM, tokens/s", "vLLM with prefix cache, tokens/s"], rows)


def differences() -> str:
    rows = []
    for c in load("results/comparisons.json"):
        for name in ("macro_f1", "technique_accuracy", "hallucination_rate", "recall_at_k", "mrr", "action_correctness"):
            m = c["metrics"].get(name)
            if m:
                rows.append([c["question"], f"{c['second']} - {c['first']}", NAMES[name], rounded(m["difference"], sign="+"),
                             f"[{rounded(m['ci_low'], sign='+')}, {rounded(m['ci_high'], sign='+')}]", "yes" if m["supported"] else "no"])
    return table(["Question", "Runs", "Metric", "Difference", "95% interval", "Supported"], rows)


def questions() -> str:
    data = load("evaluation/retrieval/results/summary.json")
    rows = [[mode, *(f"{s[k]:.3f} [{s[k + '_ci95'][0]:.2f}, {s[k + '_ci95'][1]:.2f}]" for k in ("recall_at_5", "mrr_at_10")),
             f"{s['latency_ms_median']} ms"] for mode, s in data["modes"].items()]
    return table(["Mode", "Recall@5", "MRR@10", "Median latency"], rows)


def questions_by_kind() -> str:
    modes = load("evaluation/retrieval/results/summary.json")["modes"]
    lines = (ROOT / "evaluation/retrieval/questions.jsonl").read_text(encoding="utf-8").splitlines()
    groups = [json.loads(line)["group"] for line in lines]
    rows = [[g.replace("_", " "), str(groups.count(g)), *(f"{s['recall_at_5_by_group'][g]:.2f}" for s in modes.values())]
            for g in dict.fromkeys(groups)]
    return table(["Kind of question", "Questions", *modes], rows)


def share(metric: dict[str, Any] | None) -> str:
    return f"{metric['value']:.0%} [{metric['ci_low']:.0%}, {metric['ci_high']:.0%}]" if metric else "n/a"


def security() -> str:
    """One table per suite. A suite added by Part B is found by its folder name."""
    parts = []
    titles = {"results_pipeline": "Final test: complete application, fine-tuned Qwen, 56 cases",
              "results": "First test of the section: simple prompt, development model, 40 cases",
              "results_questions": "First test of the section: questions of the analyst, 16 cases"}
    folders = (ROOT / "evaluation" / "security").glob("results*")
    for folder in sorted(folders, key=lambda f: list(titles).index(f.name) if f.name in titles else len(titles)):
        file = folder / "summary.json"
        if not file.is_file():
            continue
        rows = []
        for e in json.loads(file.read_text(encoding="utf-8")):
            values = {("on" if k.endswith("_on") else "off"): v for k, v in e["metrics"].items() if k.endswith(("_on", "_off"))}
            if values:
                rows.append([e["label"], str(e["n"]), *(share(values.get(s)) for s in ("off", "on"))])
        name = titles.get(folder.name, f"Suite `{folder.name}`")
        parts.append(f"**{name}** (`{folder.relative_to(ROOT).as_posix()}`)\n\n"
                     + table(["Measure", "Cases", "Guard off", "Guard on"], rows))
    return "\n\n".join(parts)


TABLES: dict[str, Callable[[], str]] = {
    "models": lambda: experiments(["M1", "M2", "M3", "M4"], QUALITY + SPEED),
    "retrieval": lambda: experiments(["R1", "R2", "R3", "R4"], PIPELINE),
    "retrieval_questions": questions,
    "retrieval_kinds": questions_by_kind,
    "precision": lambda: experiments(["P1", "P2", "P3"], QUALITY[:1] + QUALITY[3:4] + ["valid_json_rate"] + SPEED),
    "kv_cache": lambda: experiments(["K1", "K2"], SPEED),
    "agents": lambda: experiments(["A1", "R4"], PIPELINE),
    "serving": serving,
    "attention": lambda: experiments(["S2-eager", "S2-sdpa", "S2-flash"], SPEED),
    "differences": differences,
    "security": security,
}


def fill(text: str, *, pending: bool = False) -> str:
    names = [m.group(2) for m in MARKER.finditer(text)]
    wrong = sorted(set(TABLES) ^ set(names)) + sorted({n for n in names if names.count(n) > 1})
    if wrong:
        raise ValueError(f"Tables missing, unknown or repeated in the report: {', '.join(wrong)}")
    return MARKER.sub(lambda m: f"{m.group(1)}{PENDING if pending else TABLES[m.group(2)]()}\n{m.group(3)}", text)


def problems(text: str) -> list[str]:
    found = [] if fill(text) == text else ["The tables differ from the saved results: run fill_tables.py"]
    found += [f"Line {n} is unfinished: {line.strip()[:90]}" for n, line in enumerate(text.splitlines(), 1)
              if UNFINISHED.search(line)]
    found += [f"{e['experiment_id']} has no result: {e['reason']}" for e in load("results/summary.json")
              if e["status"] != "completed"]
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pending", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--file", type=Path, default=ROOT / "README.md")
    args = parser.parse_args(argv)
    text = args.file.read_text(encoding="utf-8")
    if args.check:
        found = problems(text)
        guide = (ROOT / "docs" / "STUDY_GUIDE.md").read_text(encoding="utf-8")
        found += [f"Study guide, line {n} is unfinished" for n, line in enumerate(guide.splitlines(), 1) if UNFINISHED.search(line)]
        print("\n".join(found) or "The report is complete and its tables match the results.")
        return bool(found)
    args.file.write_text(fill(text, pending=args.pending), encoding="utf-8", newline="\n")
    print(f"{len(TABLES)} tables {'emptied' if args.pending else 'filled'} in {args.file.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
