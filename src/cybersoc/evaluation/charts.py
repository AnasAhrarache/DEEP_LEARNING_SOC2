"""Charts of the report, as PNG files. A chart exists only when there is a real result to show."""
from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cybersoc.shared.contracts import ExperimentResult

from .plan import GROUPS

SERIES = ("#257de0", "#f47230", "#00b894")  # checked for colour-blind readers, always used in this order
SURFACE, INK, MUTED, GRID = "#ffffff", "#191919", "#666666", "#e4e4e4"
PANELS = {
    "model": ("macro_f1", "accuracy", "technique_accuracy", "valid_json_rate"),
    "fine_tuning": ("macro_f1", "technique_accuracy", "valid_json_rate", "hallucination_rate"),
    "precision": ("macro_f1", "ttft_ms", "tokens_per_s", "peak_gpu_mb"),
    "kv_cache": ("ttft_ms", "tokens_per_s", "latency_ms"),
    "attention": ("ttft_ms", "tokens_per_s", "peak_gpu_mb"),
    "retrieval": ("macro_f1", "recall_at_k", "faithfulness", "latency_ms"),
    "agents": ("macro_f1", "action_correctness", "faithfulness", "latency_ms"),
}


def _pyplot() -> Any:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "sans-serif", "font.size": 10, "text.color": INK, "axes.edgecolor": GRID,
                         "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": INK, "axes.titlesize": 11,
                         "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "axes.titlecolor": INK})
    return plt


def _clean(axis: Any, grid: str) -> None:
    axis.spines[["top", "right", "left", "bottom"]].set_visible(False)
    axis.grid(axis=grid, color=GRID, linewidth=0.8)
    axis.set_axisbelow(True)
    axis.tick_params(length=0)


def _save(plt: Any, figure: Any, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path, dpi=160, bbox_inches="tight", metadata={"Software": None})
    plt.close(figure)


def bars(title: str, results: Sequence[ExperimentResult], metrics: Sequence[str], path: Path) -> bool:
    """One small panel per metric and one row per run, with the 95% interval as a thin line."""
    from .report import name_of

    metrics = [k for k in metrics if any(k in r.metrics for r in results)]
    if not metrics:
        return False
    plt = _pyplot()
    figure, axes = plt.subplots(1, len(metrics), figsize=(2.2 + 2.7 * len(metrics), 1.3 + 0.42 * len(results)),
                                sharey=True, squeeze=False)
    for axis, metric in zip(axes[0], metrics, strict=True):
        _clean(axis, "x")
        top = 1.0
        for row, result in enumerate(results):
            value = result.metrics.get(metric)
            if value is None:
                axis.text(0, row, " n/a", va="center", color=MUTED)
                continue
            axis.barh(row, value.value, height=0.42, color=SERIES[0])
            end = value.value
            if value.ci_low is not None and value.ci_high is not None:
                axis.plot([value.ci_low, value.ci_high], [row, row], color=INK, linewidth=1.2)
                end = max(end, value.ci_high)
            text = f"{value.value:.2f}" if not value.unit else f"{value.value:,.0f}"
            axis.annotate(text, (end, row), xytext=(5, 0), textcoords="offset points", va="center", color=INK)
            top = max(top, end) if value.unit else top
        unit = next(r.metrics[metric].unit for r in results if metric in r.metrics)
        axis.set_title(f"{name_of(metric)}{f' ({unit})' if unit else ''}", loc="left")
        axis.set_xlim(0, top * 1.22)
        if unit:
            axis.locator_params(axis="x", nbins=4)
        else:
            axis.set_xticks([0, 0.5, 1])
    axes[0][0].set_yticks(range(len(results)), [r.label for r in results])
    axes[0][0].invert_yaxis()
    figure.suptitle(title, x=0.01, ha="left", fontsize=13)
    figure.tight_layout()
    _save(plt, figure, path)
    return True


def lines(title: str, series: Mapping[str, Sequence[tuple[float, float]]], x_name: str, y_name: str, path: Path,
          ticks: Sequence[float] | None = None) -> bool:
    series = {k: v for k, v in series.items() if v}
    if not series:
        return False
    plt = _pyplot()
    figure, axis = plt.subplots(figsize=(7, 3.8))
    _clean(axis, "y")
    for color, (name, points) in zip(SERIES, series.items(), strict=False):
        axis.plot(*zip(*points, strict=True), color=color, linewidth=2, label=name, solid_capstyle="round",
                  **({"marker": "o", "markersize": 7, "markeredgecolor": SURFACE} if ticks else {}))
        if ticks:  # a few measured points; the ends of two loss curves are too close for labels
            axis.annotate(f"{points[-1][1]:,.0f}", points[-1], xytext=(7, 0), textcoords="offset points", va="center",
                          color=INK)
    axis.set(xlabel=x_name, ylabel=y_name)
    axis.set_ylim(bottom=0)
    if ticks:
        axis.set_xticks(ticks)
    if len(series) > 1:
        axis.legend(frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncols=len(series))
    figure.suptitle(title, x=0.01, ha="left", fontsize=13)
    figure.tight_layout()
    _save(plt, figure, path)
    return True


def _batches(results: Mapping[str, ExperimentResult]) -> dict[str, list[tuple[float, float]]]:
    series: dict[str, list[tuple[float, float]]] = {"Transformers": [], "vLLM": [], "vLLM, prefix cache": []}
    for result in results.values():
        if result.comparison == "serving" and result.status == "completed" and "tokens_per_s" in result.metrics:
            name = "Transformers" if result.config["engine"] == "hf" else (
                "vLLM, prefix cache" if result.config["prefix_cache"] else "vLLM")
            series[name].append((result.config["batch"], result.metrics["tokens_per_s"].value))
    return {k: sorted(v) for k, v in series.items()}


def loss_curves(raw: Path) -> dict[str, list[tuple[float, float]]]:
    """Training loss by step. scripts/models/train.py writes one file per model."""
    curves = {}
    for path in sorted(raw.glob("train_*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        curves[data["label"]] = [(p["step"], p["loss"]) for p in data["history"] if "loss" in p]
    return curves


def draw_all(results: Mapping[str, ExperimentResult], raw: Path, folder: Path) -> list[str]:
    folder.mkdir(parents=True, exist_ok=True)
    for old in folder.glob("*.png"):  # this folder holds only generated charts
        old.unlink()
    drawn = []
    for key, metrics in PANELS.items():
        title, ids = GROUPS[key]
        done = [results[i] for i in ids if results[i].status == "completed"]
        if done and bars(title, done, metrics, folder / f"{key}.png"):
            drawn.append(key)
    if lines("Tokens per second by batch size", _batches(results), "Batch size", "Tokens per second",
             folder / "serving.png", ticks=(1, 4, 8)):
        drawn.append("serving")
    if lines("Training loss", loss_curves(raw), "Step", "Loss", folder / "training_loss.png"):
        drawn.append("training_loss")
    return drawn
