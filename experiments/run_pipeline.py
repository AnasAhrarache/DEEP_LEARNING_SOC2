"""Run the complete application on the test alerts: R1 to R4 (retrieval modes) and A1 (single agent).

    python experiments/run_pipeline.py                      # all five, with the backends of .env
    python experiments/run_pipeline.py --only R4 A1
    python experiments/run_pipeline.py --out /tmp/try       # the only way to run it with mocks

It saves after every alert. Start the same command again to resume. Mocks can never write to results/.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from cybersoc.evaluation.plan import BY_ID, EXPERIMENTS
from cybersoc.evaluation.raw import RAW, RESULTS, RawError, RawFile, load_split
from cybersoc.shared.contracts import CONTRACT_VERSION, InvestigationConfig
from cybersoc.shared.factory import Settings, build_runtime

IDS = tuple(e.id for e in EXPERIMENTS if e.comparison in ("retrieval", "agents"))
BACKENDS = ("model", "retriever", "graph", "engine", "guard", "audit")
MAX_FAILURES_IN_A_ROW = 5  # then the server is probably down: stop instead of saving useless failures


def backends(settings: Settings) -> dict[str, str]:
    return {name: getattr(settings, f"{name}_backend") for name in BACKENDS}


def check_output(folder: Path, active: dict[str, str]) -> None:
    mocks = [name for name, kind in active.items() if kind == "mock"]
    if mocks and folder.resolve().is_relative_to(RESULTS.resolve()):
        raise SystemExit(f"Refused: these backends are mocks: {', '.join(mocks)}. Mock output is never a result. "
                         "Set them to real in .env, or use --out with a temporary folder.")


def run(experiment_id: str, settings: Settings, folder: Path, *, split: str = "test", limit: int | None = None,
        retry_failed: bool = False, hardware: str | None = None) -> RawFile:
    plan = BY_ID[experiment_id]
    active = backends(settings)
    check_output(folder, active)
    alerts, _, dataset = load_split(split)
    alerts = alerts[:limit]
    config = InvestigationConfig(**plan.config)
    meta: dict[str, Any] = {
        "experiment_id": plan.id, "split": split, "dataset": dataset, "backends": active,
        "hardware": plan.where if hardware is None else hardware, "contract": CONTRACT_VERSION,
        "config": plan.config | {"alerts": len(alerts), "model": settings.model_name,
                                 "graph_engine": settings.graph_engine, "embedding_model": settings.embedding_model,
                                 "chunk_size": settings.chunk_size, "chunk_overlap": settings.chunk_overlap}}
    raw = RawFile(folder / f"{plan.id}.jsonl", meta)
    saved = raw.of_kind("investigation")
    failed = {r["alert_id"] for r in saved if r["investigation"]["status"] == "failed"}
    done = {r["alert_id"] for r in saved} - (failed if retry_failed else set())
    todo = [a for a in alerts if a.id not in done]
    if not todo:
        if not raw.finished:
            raw.finish(failed=len(failed))
        print(f"{plan.id}: already complete ({len(done)} alerts)")
        return raw
    runtime = build_runtime(settings)  # new for each experiment: the graph must not keep the alerts of another run
    in_a_row = 0
    for number, alert in enumerate(todo, len(alerts) - len(todo) + 1):
        result = runtime.engine.investigate(alert, config)
        raw.add("investigation", alert_id=alert.id, investigation=result.model_dump(mode="json"))
        (failed.add if result.status == "failed" else failed.discard)(alert.id)
        in_a_row = in_a_row + 1 if result.status == "failed" else 0
        print(f"{plan.id} {number}/{len(alerts)} {alert.id}: {result.status}, {result.latency_ms / 1000:.1f} s"
              + (f" ({result.error})" if result.error else ""), flush=True)
        if in_a_row == MAX_FAILURES_IN_A_ROW:
            raise RawError(f"{plan.id}: {in_a_row} failures in a row. Check the model server, "
                           "then start again with --retry-failed.")
    raw.finish(failed=len(failed))
    return raw


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", nargs="+", choices=IDS, default=IDS)
    parser.add_argument("--out", type=Path, default=RAW)
    parser.add_argument("--limit", type=int, help="first alerts only, for a quick try outside results/")
    parser.add_argument("--retry-failed", action="store_true")
    parser.add_argument("--hardware", help="when the model does not run on the card of the plan")
    args = parser.parse_args(argv)
    if args.limit and args.out.resolve().is_relative_to(RESULTS.resolve()):
        parser.error("--limit is for a quick try: use it with --out")
    settings = Settings()
    print("Backends:", ", ".join(f"{k}={v}" for k, v in backends(settings).items()))
    try:
        for id_ in args.only:
            run(id_, settings, args.out, limit=args.limit, retry_failed=args.retry_failed, hardware=args.hardware)
    except RawError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
