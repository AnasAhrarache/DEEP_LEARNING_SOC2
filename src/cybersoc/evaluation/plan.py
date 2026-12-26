"""Every experiment of the project: what it compares and with which settings. The report lists them all."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

QWEN, PHI, SMALL = "Qwen/Qwen3-4B", "microsoft/Phi-4-mini-instruct", "Qwen/Qwen3-1.7B"
RTX, T4 = "NVIDIA GeForce RTX 5060 8 GB", "Tesla T4 on Kaggle or Colab"
WAITING_GPU = "The run on the GPU has not been done yet"
WAITING_KAGGLE = "The run on a Tesla T4 (Kaggle or Colab) has not been done yet"
WAITING_MERGE = "Needs the merged project with every real backend, and the final model"


@dataclass(frozen=True)
class Experiment:
    id: str
    comparison: str
    label: str
    where: str
    reason: str
    config: dict[str, Any] = field(default_factory=dict)


def _model(id_: str, comparison: str, label: str, model: str, precision: str, *, tuned: bool = False,
           kaggle: bool = False) -> Experiment:
    return Experiment(id_, comparison, label, T4 if kaggle else RTX, WAITING_KAGGLE if kaggle else WAITING_GPU,
                      {"model": model, "precision": precision, "fine_tuned": tuned, "attention": "sdpa",
                       "use_cache": True, "max_tokens": 512})


def _cache(id_: str, label: str, use_cache: bool) -> Experiment:
    return Experiment(id_, "kv_cache", label, RTX, WAITING_GPU,
                      {"model": QWEN, "precision": "int4", "fine_tuned": False, "attention": "sdpa",
                       "use_cache": use_cache, "max_tokens": 64, "alerts": 10})


def _serving(engine: str, batch: int, prefix_cache: bool) -> Experiment:
    name = {"hf": "Transformers", "vllm": "vLLM"}[engine]
    suffix = "-prefix" if prefix_cache else ""
    return Experiment(f"S1-{engine}-b{batch}{suffix}", "serving",
                      f"{name}, batch {batch}{', prefix cache' if prefix_cache else ''}", RTX, WAITING_GPU,
                      {"model": SMALL, "precision": "bf16", "engine": engine, "batch": batch,
                       "prefix_cache": prefix_cache, "max_tokens": 128, "alerts": 16})


def _attention(kind: str, label: str) -> Experiment:
    return Experiment(f"S2-{kind}", "attention", label, RTX, WAITING_GPU,
                      {"model": SMALL, "precision": "bf16", "attention": kind, "use_cache": True,
                       "max_tokens": 128, "alerts": 10})


def _pipeline(id_: str, comparison: str, label: str, retrieval: str, agents: str) -> Experiment:
    return Experiment(id_, comparison, label, RTX, WAITING_MERGE,
                      {"retrieval_mode": retrieval, "agent_mode": agents, "top_k": 5, "max_tokens": 512,
                       "temperature": 0, "seed": 42})


EXPERIMENTS: tuple[Experiment, ...] = (
    _model("M1", "model", "Qwen3-4B, base, INT4", QWEN, "int4"),
    _model("M2", "model", "Phi-4-mini, base, INT4", PHI, "int4"),
    _model("M3", "fine_tuning", "Qwen3-4B, fine-tuned, INT4", QWEN, "int4", tuned=True),
    _model("M4", "fine_tuning", "Phi-4-mini, fine-tuned, INT4", PHI, "int4", tuned=True),
    _model("P1", "precision", "Qwen3-4B, base, FP16", QWEN, "fp16", kaggle=True),
    _model("P2", "precision", "Qwen3-4B, base, INT8", QWEN, "int8", kaggle=True),
    _model("P3", "precision", "Qwen3-4B, base, INT4", QWEN, "int4", kaggle=True),
    _cache("K1", "KV cache on", True),
    _cache("K2", "KV cache off", False),
    *(_serving("hf", b, False) for b in (1, 4, 8)),
    *(_serving("vllm", b, p) for p in (False, True) for b in (1, 4, 8)),
    _attention("eager", "Eager attention"),
    _attention("sdpa", "SDPA attention"),
    _attention("flash", "Flash attention (PyTorch backend, forced)"),
    _pipeline("R1", "retrieval", "No retrieval, multi-agent", "none", "multi"),
    _pipeline("R2", "retrieval", "Vector retrieval, multi-agent", "vector", "multi"),
    _pipeline("R3", "retrieval", "Graph retrieval, multi-agent", "graph", "multi"),
    _pipeline("R4", "retrieval", "Hybrid retrieval, multi-agent", "hybrid", "multi"),
    _pipeline("A1", "agents", "Hybrid retrieval, single agent", "hybrid", "single"),
)
BY_ID = {e.id: e for e in EXPERIMENTS}

# (first, second, question): the difference is second minus first, on the same alerts.
PAIRS = (
    ("M1", "M2", "Phi against Qwen, base models"),
    ("M3", "M4", "Phi against Qwen, fine-tuned models"),
    ("M1", "M3", "Effect of fine-tuning on Qwen"),
    ("M2", "M4", "Effect of fine-tuning on Phi"),
    ("P1", "P2", "INT8 against FP16"),
    ("P1", "P3", "INT4 against FP16"),
    ("R1", "R2", "Vector retrieval against none"),
    ("R1", "R3", "Graph retrieval against none"),
    ("R1", "R4", "Hybrid retrieval against none"),
    ("R2", "R4", "Hybrid against vector retrieval"),
    ("A1", "R4", "Several agents against one"),
)
# What each table and chart shows. A run may appear in several comparisons.
GROUPS = {
    "model": ("Base models", ("M1", "M2")),
    "fine_tuning": ("Base against fine-tuned models", ("M1", "M3", "M2", "M4")),
    "precision": ("Precision of the weights", ("P1", "P2", "P3")),
    "kv_cache": ("KV cache", ("K1", "K2")),
    "serving": ("Transformers against vLLM", tuple(e.id for e in EXPERIMENTS if e.comparison == "serving")),
    "attention": ("Attention implementations", tuple(e.id for e in EXPERIMENTS if e.comparison == "attention")),
    "retrieval": ("Retrieval modes", ("R1", "R2", "R3", "R4")),
    "agents": ("One agent against several", ("A1", "R4")),
}
