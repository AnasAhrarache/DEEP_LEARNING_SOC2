"""The experiments that send alerts directly to a model on a GPU: M1-M4, P1-P3, K1, K2, S1 and S2.

`experiments/run_gpu.py` is the command. The model is an argument here, so the logic is tested without a GPU.
"""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cybersoc.models.prompts import PROMPT_VERSION, build_messages, prompt_hash
from cybersoc.shared.contracts import Alert

from .plan import Experiment
from .raw import RawFile, load_split

REPEATS = 3
SPEED_ALERTS = 10


def open_raw(plan: Experiment, folder: Path, split: str, facts: dict[str, Any]) -> tuple[RawFile, list[Alert]]:
    """`facts` describes the machine and the model: hardware, versions, and the adapter if there is one."""
    alerts, _, dataset = load_split(split)
    meta = {"experiment_id": plan.id, "split": split, "dataset": dataset, "config": plan.config,
            "prompt": f"{PROMPT_VERSION}:{prompt_hash()}", **facts}
    return RawFile(folder / f"{plan.id}.jsonl", meta), alerts


def run_quality(raw: RawFile, model: Any, alerts: Sequence[Alert], config: dict[str, Any]) -> None:
    """One greedy answer to every alert, without a schema constraint and without repair, then the speed test."""
    options = {"max_tokens": config["max_tokens"]}
    done = raw.done("prediction", "alert_id")
    for number, alert in enumerate(alerts, 1):
        if alert.id in done:
            continue
        a = model.generate(build_messages(alert), **options)
        raw.add("prediction", alert_id=alert.id, text=a.text, prompt_tokens=a.prompt_tokens,
                completion_tokens=a.completion_tokens, ttft_ms=a.ttft_ms, latency_ms=a.latency_ms,
                finish_reason=a.finish_reason)
        print(f"{raw.meta['experiment_id']} {number}/{len(alerts)}: {a.latency_ms / 1000:.1f} s", flush=True)
    if raw.meta["split"] == "test":
        run_speed(raw, model, alerts[:SPEED_ALERTS], options)
    raw.finish(peak_gpu_mb=model.peak_gpu_mb())


def run_speed(raw: RawFile, model: Any, alerts: Sequence[Alert], options: dict[str, Any]) -> None:
    """Three passes over the same alerts, after two answers that are not counted."""
    for alert in alerts[:2]:
        model.generate(build_messages(alert), **options)
    done = raw.done("speed", "item", "repeat")
    for repeat in range(REPEATS):
        for alert in alerts:
            if (alert.id, repeat) in done:
                continue
            a = model.generate(build_messages(alert), **options)
            raw.add("speed", item=alert.id, repeat=repeat, prompt_tokens=a.prompt_tokens,
                    completion_tokens=a.completion_tokens, ttft_ms=a.ttft_ms, latency_ms=a.latency_ms)


def run_single_speed(raw: RawFile, model: Any, alerts: Sequence[Alert], config: dict[str, Any]) -> None:
    """K1, K2 and S2: every answer has the same number of tokens, so that only the setting changes the time."""
    run_speed(raw, model, alerts[:config["alerts"]],
              {"max_tokens": config["max_tokens"], "use_cache": config["use_cache"], "exact_length": True})
    raw.finish(peak_gpu_mb=model.peak_gpu_mb())


def run_batches(raw: RawFile, model: Any, alerts: Sequence[Alert], config: dict[str, Any]) -> None:
    """S1: the same alerts in batches, answers of a fixed length.

    Before each pass the prefix cache is emptied, then one other alert is answered. With the cache on, a prompt can
    then only reuse the common instructions, as in real use, and never its own copy from an earlier pass.
    """
    size, tokens = config["batch"], config["max_tokens"]
    prompts = [build_messages(a) for a in alerts[:config["alerts"]]]
    other = build_messages(alerts[config["alerts"]])
    model.generate_batch(prompts[:size], max_tokens=tokens)  # not counted
    done = raw.done("speed", "item", "repeat")
    for repeat in range(REPEATS):
        if hasattr(model, "reset_cache"):
            model.reset_cache()
        model.generate_batch([other], max_tokens=8)
        for start in range(0, len(prompts), size):
            if (start // size, repeat) in done:
                continue
            a = model.generate_batch(prompts[start:start + size], max_tokens=tokens)
            raw.add("speed", item=start // size, repeat=repeat, batch=size, prompt_tokens=a.prompt_tokens,
                    completion_tokens=a.completion_tokens, ttft_ms=a.ttft_ms, latency_ms=a.latency_ms)
    peak = model.peak_gpu_mb()
    raw.finish(**({} if peak is None else {"peak_gpu_mb": peak}))


def run(plan: Experiment, raw: RawFile, model: Any, alerts: Sequence[Alert]) -> None:
    if plan.comparison in ("kv_cache", "attention"):
        run_single_speed(raw, model, alerts, plan.config)
    elif plan.comparison == "serving":
        run_batches(raw, model, alerts, plan.config)
    else:
        run_quality(raw, model, alerts, plan.config)
