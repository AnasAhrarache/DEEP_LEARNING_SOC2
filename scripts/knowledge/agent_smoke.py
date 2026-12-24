#!/usr/bin/env python3
"""Functional check: run the 11 sample alerts with a real local model, in multi-agent and single-agent modes.

    python scripts/knowledge/agent_smoke.py

It uses the real graph, retriever and engine, and MODEL_BACKEND from .env ("basic" by default here). The guard and
audit log are the mocks unless .env says "real". This is not a performance result.
It saves after each alert and resumes: finished alerts are not run again, unless you pass --restart.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter
from pathlib import Path

from cybersoc.shared.contracts import AgentMode, Alert, GroundTruth, Investigation, InvestigationConfig
from cybersoc.shared.factory import Settings, build_runtime

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "evaluation" / "retrieval" / "agent_smoke"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--restart", action="store_true", help="run every alert again")
    args = parser.parse_args()
    os.environ.setdefault("CYBERSOC_RUN_TIMEOUT_S", "1800")  # a laptop without GPU is slow
    os.environ.setdefault("CYBERSOC_MODEL_TIMEOUT_S", "600")
    settings = Settings(retriever_backend="real", graph_backend="real", engine_backend="real")
    if settings.model_backend == "mock":
        settings.model_backend = "basic"
    if settings.model_backend == "basic":
        from cybersoc.shared.basic_model import check_server
        ok, message = check_server(settings)
        if not ok:
            raise SystemExit(message)
    runtime = build_runtime(settings)
    lines = (ROOT / "data" / "samples" / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    alerts = [Alert.model_validate_json(line) for line in lines if line.strip()]
    OUT.mkdir(parents=True, exist_ok=True)
    results: list[tuple[str, Investigation]] = []
    for mode in (AgentMode.MULTI, AgentMode.SINGLE):
        for alert in alerts:
            file = OUT / f"{mode.value}-{alert.id.split(':')[1]}.json"
            if file.exists() and not args.restart:
                inv = Investigation.model_validate_json(file.read_text(encoding="utf-8"))
                if inv.status != "failed":
                    results.append((mode.value, inv))
                    continue
            start = time.perf_counter()
            inv = runtime.engine.investigate(alert, InvestigationConfig(agent_mode=mode))
            file.write_text(inv.model_dump_json(indent=1) + "\n", encoding="utf-8", newline="\n")
            answers = [e.payload for e in getattr(runtime.audit, "events", [])  # the mock audit log keeps them
                       if e.investigation_id == inv.id and e.event_type == "decision"]
            file.with_suffix(".answers.txt").write_text(json.dumps(answers, indent=1) + "\n", encoding="utf-8",
                                                        newline="\n")
            results.append((mode.value, inv))
            print(f"{mode.value} {alert.id}: {inv.status} in {time.perf_counter() - start:.0f} s {inv.error or ''}",
                  flush=True)
    # The labels are read only now, for the table. No model, graph or prompt sees them.
    lines = (ROOT / "data" / "samples" / "labels.jsonl").read_text(encoding="utf-8").splitlines()
    labels = {t.alert_id: t for t in (GroundTruth.model_validate_json(line) for line in lines if line.strip())}
    backends = {k: getattr(settings, f"{k}_backend") for k in ("model", "retriever", "graph", "engine", "guard", "audit")}
    (OUT / "README.md").write_text(summary(results, backends, settings, labels), encoding="utf-8", newline="\n")
    print(f"Saved in {OUT}: {dict(Counter(i.status for _, i in results))}")


def summary(results: list[tuple[str, Investigation]], backends: dict[str, str], settings: Settings,
            labels: dict[str, GroundTruth]) -> str:
    out = ["# Functional check of the agents", "",
           "Written by `scripts/knowledge/agent_smoke.py`. It shows that the workflow runs from start to finish with a",
           "real model. It is **not** a performance result: 11 sample alerts, a small development model, one run.", "",
           f"Model: `{settings.model_name}`. Backends: " + ", ".join(f"{k} `{v}`" for k, v in backends.items())
           + f". Graph engine: `{settings.graph_engine}`. Embedder: `{settings.embedding_model}`.", "",
           "| Mode | Alert | Status | Verdict | Label | Actions | Repairs | Invalid citations | Seconds | Error |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for mode, i in results:
        verdict = "" if not i.analysis else "out of scope" if i.analysis.out_of_scope else i.analysis.verdict.value
        label = labels[i.alert_id]
        expected = "out of scope" if label.out_of_scope else label.verdict.value
        if verdict and i.metadata.get("forced_out_of_scope"):
            verdict += " (forced: no event cited)"
        actions = ", ".join(a.type.value for a in i.actions)
        error = (i.error or "").replace("|", "/").replace("\n", " ")[:120]
        out.append(f"| {mode} | {i.alert_id} | {i.status} | {verdict} | {expected} | {actions} | {i.metadata.get('repairs', 0)} | "
                   f"{i.metadata.get('invalid_citations', 0)} | {i.latency_ms / 1000:.0f} | {error} |")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    main()
