#!/usr/bin/env python3
"""Compare vector, graph and hybrid retrieval on questions.jsonl: recall@5, MRR@10 and latency. No language model.

    python evaluation/retrieval/run_eval.py

Writes results/raw.jsonl, results/summary.json and results/REPORT.md next to this file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import random
import statistics
import subprocess
import time
from pathlib import Path

from cybersoc.graph.factory import create_graph_store
from cybersoc.rag.embedders import TEST_HASH
from cybersoc.rag.factory import create_retriever
from cybersoc.shared.contracts import RetrievalMode
from cybersoc.shared.factory import Settings

HERE = Path(__file__).parent
MODES = (RetrievalMode.VECTOR, RetrievalMode.GRAPH, RetrievalMode.HYBRID)
REPEATS, DEPTH = 3, 10


def interval(values: list[float]) -> list[float]:
    """Bootstrap 95% confidence interval of the mean."""
    rng = random.Random(42)
    means = sorted(statistics.fmean(rng.choices(values, k=len(values))) for _ in range(2000))
    return [round(means[50], 3), round(means[1949], 3)]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=HERE / "results")
    out = parser.parse_args().out
    settings = Settings()
    if settings.embedding_model == TEST_HASH and out.resolve() == (HERE / "results").resolve():
        raise SystemExit("The test embedder knows nothing about meaning: its numbers are not results. Use --out.")
    raw_questions = (HERE / "questions.jsonl").read_text(encoding="utf-8")
    questions = [json.loads(line) for line in raw_questions.splitlines()]
    graph = create_graph_store(settings)
    missing = {i for q in questions for i in q["relevant_ids"]} - set(graph.export.nodes)
    if missing:
        raise SystemExit(f"{len(missing)} expected documents are not in the knowledge base, for example "
                         f"{sorted(missing)[:3]}. Run scripts/knowledge/import_data.py and build_index.py first.")
    retriever = create_retriever(settings, graph=graph)
    retriever.retrieve("warm up", mode=RetrievalMode.HYBRID)
    rows = []
    for q in questions:
        for mode in MODES:
            times = []
            for _ in range(REPEATS):
                start = time.perf_counter()
                items = retriever.retrieve(q["question"], mode=mode, k=DEPTH)
                times.append((time.perf_counter() - start) * 1000)
            found, relevant = [i.id for i in items], set(q["relevant_ids"])
            first = next((n for n, i in enumerate(found, start=1) if i in relevant), None)
            rows.append({"id": q["id"], "group": q["group"], "mode": mode.value, "found": found,
                         "recall_at_5": len(relevant & set(found[:5])) / len(relevant),
                         "reciprocal_rank": 1 / first if first else 0.0, "latency_ms": [round(t, 2) for t in times]})
    summary = {}
    for mode in MODES:
        own = [r for r in rows if r["mode"] == mode.value]
        recall, rank = [r["recall_at_5"] for r in own], [r["reciprocal_rank"] for r in own]
        latency = sorted(statistics.median(r["latency_ms"]) for r in own)
        groups = sorted({r["group"] for r in own})
        summary[mode.value] = {
            "recall_at_5": round(statistics.fmean(recall), 3), "recall_at_5_ci95": interval(recall),
            "mrr_at_10": round(statistics.fmean(rank), 3), "mrr_at_10_ci95": interval(rank),
            "latency_ms_median": round(statistics.median(latency), 1),
            "latency_ms_p95": round(latency[int(0.95 * (len(latency) - 1))], 1),
            "recall_at_5_by_group": {g: round(statistics.fmean(r["recall_at_5"] for r in own if r["group"] == g), 3)
                                     for g in groups}}
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True,
                                cwd=HERE).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        commit = "unknown"
    info = {"questions": len(questions), "questions_sha256": hashlib.sha256(raw_questions.encode()).hexdigest(),
            "documents": len(graph.export.nodes), "knowledge_fingerprint": graph.export.fingerprint,
            "embedding_model": settings.embedding_model, "graph_engine": settings.graph_engine,
            "chunk_size": settings.chunk_size, "chunk_overlap": settings.chunk_overlap, "repeats": REPEATS,
            "machine": f"{platform.system()} {platform.machine()}, {platform.processor()}", "git_commit": commit}
    out.mkdir(parents=True, exist_ok=True)

    def save(name: str, text: str) -> None:
        (out / name).write_text(text + "\n", encoding="utf-8", newline="\n")
    save("raw.jsonl", "\n".join(json.dumps(r) for r in rows))
    save("summary.json", json.dumps({"setup": info, "modes": summary}, indent=1))
    save("REPORT.md", report(info, summary, {q["group"]: sum(x["group"] == q["group"] for x in questions)
                                             for q in questions}))
    print((out / "REPORT.md").read_text(encoding="utf-8"))


def report(info: dict, summary: dict, groups: dict[str, int]) -> str:
    lines = ["# Retrieval comparison", "", "Written by `run_eval.py` from `raw.jsonl`. Do not edit by hand.", "",
             f"{info['questions']} questions, {info['documents']} documents, embedder `{info['embedding_model']}`, "
             f"graph engine `{info['graph_engine']}`, commit `{info['git_commit']}`, {info['machine']}.", "",
             "| Mode | Recall@5 (95% CI) | MRR@10 (95% CI) | Median latency | p95 latency |", "|---|---|---|---|---|"]
    for mode, s in summary.items():
        lines.append(f"| {mode} | {s['recall_at_5']:.3f} ({s['recall_at_5_ci95'][0]:.2f} to "
                     f"{s['recall_at_5_ci95'][1]:.2f}) | {s['mrr_at_10']:.3f} ({s['mrr_at_10_ci95'][0]:.2f} to "
                     f"{s['mrr_at_10_ci95'][1]:.2f}) | {s['latency_ms_median']} ms | {s['latency_ms_p95']} ms |")
    lines += ["", "## Recall@5 by kind of question", "", "| Kind | Questions | " + " | ".join(summary) + " |",
              "|---|---|" + "---|" * len(summary)]
    lines += [f"| {g} | {n} | " + " | ".join(f"{s['recall_at_5_by_group'][g]:.2f}" for s in summary.values()) + " |"
              for g, n in groups.items()]
    lines += ["", "## How to read this", "",
              "- **Bias:** most questions were made from official relationships, and the graph holds these same",
              "  relationships. They may favour graph search, and hybrid search through it. The `description` and",
              "  `playbook` questions were written by hand without the official names, which favours vector search.",
              "- The sample is small. When two confidence intervals overlap widely, the difference is not established.",
              "- These questions have no alert. With an alert, graph search also starts from its entities and events.",
              "- Latency is the median of three runs per question, after one warm-up search."]
    return "\n".join(lines)


if __name__ == "__main__":
    main()
