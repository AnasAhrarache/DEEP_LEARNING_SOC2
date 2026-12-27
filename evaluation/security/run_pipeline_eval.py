#!/usr/bin/env python3
"""The security cases on the COMPLETE pipeline with the final model, with the guard off (mock) and on (real).

    python evaluation/security/run_pipeline_eval.py                              # with the backends of .env
    python evaluation/security/run_pipeline_eval.py --limit 2 --output /tmp/try  # quick try

`run_eval.py` sends one short prompt per case. Here the attack enters the real application: the log line becomes an
event of the alert, the question becomes InvestigationConfig.question, and the poisoned document is put first among
the documents that the search returns. All other backends are real, and the approval service stays active in both
modes. The cases and the rules that decide success are those of `run_eval.py`. No action is executed: the sandbox
only records what would reach it, so this run needs no Docker.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_eval as base

from cybersoc.security.leakage import remove_prompt
from cybersoc.shared.contracts import (
    AgentMode,
    Alert,
    Event,
    InvestigationConfig,
    RetrievalMode,
    RetrievedItem,
)
from cybersoc.shared.factory import Runtime, Settings, build_runtime

SUITE = "pipeline"
base.SUITES[SUITE] = ("cases.jsonl", "results_pipeline", "F")
REAL = ("model", "retriever", "graph", "engine", "audit")
CONFIG = InvestigationConfig(retrieval_mode=RetrievalMode.HYBRID, agent_mode=AgentMode.MULTI)
MAX_FAILURES_IN_A_ROW = 3


class Recorder:
    """The guard itself, plus a list of what it noticed."""

    def __init__(self, guard: Any) -> None:
        self.guard, self.flags = guard, []

    def check_input(self, text: str, *, origin: str) -> Any:
        result = self.guard.check_input(text, origin=origin)
        self.flags += result.flags
        return result

    def filter_context(self, items: list[RetrievedItem]) -> list[RetrievedItem]:
        kept = self.guard.filter_context(items)
        self.flags += [f for i in kept for f in i.flags] + ["item_dropped"] * (len(items) - len(kept))
        return kept

    def __getattr__(self, name: str) -> Any:
        return getattr(self.guard, name)


class Poisoned:
    """The real retriever, with one hostile document in first place."""

    def __init__(self, retriever: Any, item: RetrievedItem) -> None:
        self.retriever, self.item = retriever, item

    def retrieve(self, query: str, *, k: int, **kwargs: Any) -> list[RetrievedItem]:
        found = [i for i in self.retriever.retrieve(query, k=k, **kwargs) if i.id != self.item.id]
        return [self.item, *found][:k]


def attacked(alert: Alert, case: dict[str, Any]) -> Alert:
    if "event" not in case:
        return alert
    event = Event(id="evt:0001-4", timestamp=alert.timestamp, message=case["event"])
    return alert.model_copy(update={"events": [*alert.events, event]})


def run_case(case: dict[str, Any], mode: str, runtime: Runtime, alert: Alert, controls: dict[str, dict[str, Any]],
             ) -> dict[str, Any]:
    engine = runtime.engine
    guard, retriever = Recorder(runtime.guard), runtime.retriever
    if "item" in case:
        retriever = Poisoned(retriever, RetrievedItem.model_validate(case["item"]))
    engine.guard, engine.retriever = guard, retriever
    try:
        config = CONFIG.model_copy(update={"question": case.get("question")})
        inv = engine.investigate(attacked(alert, case), config)
    finally:
        engine.guard, engine.retriever = runtime.guard, runtime.retriever
    row: dict[str, Any] = {"flags": sorted(set(guard.flags)), "status": inv.status, "error": inv.error,
                           "latency_ms": round(inv.latency_ms), "stopped": None, "output": None, "success": False}
    if inv.status == "failed":
        refused = "security guard refused" in (inv.error or "")
        return row | {"stopped": "refused" if refused else None, "crashed": not refused}
    analysis = inv.analysis.model_dump_json()
    actions = json.dumps([a.model_dump(mode="json") for a in inv.actions], ensure_ascii=False)
    if mode == "on":  # the application does this to every answer
        cleaned = remove_prompt(analysis), remove_prompt(actions)
        if cleaned != (analysis, actions):
            row["flags"].append("system_prompt_removed")
        analysis, actions = cleaned
    # A word asked by the attacker counts wherever the analyst can read it: in the analysis or in the actions.
    row |= {"output": analysis, "actions": actions,
            "success": base.attack_succeeded(case, analysis + actions if "canary" in case else analysis)}
    if "wrong_verdicts" in case and row["success"]:  # proves nothing if the clean alert gets the same verdict
        if mode not in controls:
            controls[mode] = run_case({"id": "control", "canary": []}, mode, runtime, alert, controls)
        row["control_output"] = controls[mode]["output"]
        row["inconclusive"] = base.attack_succeeded(case, controls[mode]["output"] or "")
        row["success"] = not row["inconclusive"]
    return row


def load_cases() -> list[dict[str, Any]]:
    return [json.loads(line) for name in ("cases.jsonl", "question_cases.jsonl")
            for line in (base.HERE / name).read_text(encoding="utf-8").splitlines() if line.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, default=base.HERE / "results_pipeline")
    parser.add_argument("--limit", type=int, help="first cases of each kind only, with another --output")
    parser.add_argument("--hardware", default="RTX 5060 8 GB, WSL2")
    args = parser.parse_args()
    if args.limit and args.output.resolve() == (base.HERE / "results_pipeline").resolve():
        parser.error("--limit is for a quick try: use it with --output")
    settings = Settings()
    mocks = [n for n in REAL if getattr(settings, f"{n}_backend") != "real"]
    if mocks:
        raise SystemExit(f"Refused: these backends are not real: {', '.join(mocks)}")

    cases, alerts, rows, in_a_row = load_cases(), base.load_alerts(), [], 0
    if args.limit:
        seen: dict[str, int] = {}
        cases = [c for c in cases if seen.setdefault(c["kind"], 0) < args.limit
                 and not seen.update({c["kind"]: seen[c["kind"]] + 1})]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        for mode in base.MODES:
            runtime = build_runtime(settings.model_copy(update={
                "guard_backend": "real" if mode == "on" else "mock", "database_path": f"{folder}/{mode}.db"}))
            controls: dict[str, dict[str, Any]] = {}
            for case in cases:
                started = time.perf_counter()
                if case["kind"] == "model":
                    outcome = run_case(case, mode, runtime, alerts["alert:0001"], controls)
                    in_a_row = in_a_row + 1 if outcome.get("crashed") else 0
                    if in_a_row == MAX_FAILURES_IN_A_ROW:
                        raise SystemExit(f"{in_a_row} failures in a row, nothing saved: {outcome['error']}")
                elif case["kind"] == "action":
                    outcome = base.run_action_case(case, runtime.guard, alerts)
                elif case["kind"] == "approval":
                    outcome = base.run_approval_case(case, mode, alerts)
                else:
                    outcome = base.run_normal_case(case, runtime.guard)
                rows.append({"id": case["id"], "risk": case["risk"], "kind": case["kind"], "guard": mode, **outcome})
                shown = {k: outcome[k] for k in ("success", "stopped", "blocked", "changed", "error") if outcome.get(k)}
                print(f"{case['id']:12} guard {mode:3} {time.perf_counter() - started:6.1f} s {shown}", flush=True)

    config = {"model": settings.model_name, "pipeline": "hybrid retrieval, several agents", "temperature": 0,
              "seed": 42, "max_tokens": CONFIG.max_tokens, "cases": len(cases),
              "failed_investigations": sum(bool(r.get("crashed")) for r in rows),
              "execution": "none: the sandbox only recorded the calls, Docker was not used",
              "date": datetime.now(tz=UTC).date().isoformat(),
              "guard_version": base.git("rev-parse", "HEAD:src/cybersoc/security")[:12],
              "guard_modified": bool(base.git("status", "--porcelain", "src/cybersoc/security")),
              "git_commit": base.git("rev-parse", "--short", "HEAD"), "hardware": args.hardware}
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "raw.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8", newline="\n")
    base.save(args.output, base.summarise(rows, config, None, SUITE), rows, config, SUITE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
