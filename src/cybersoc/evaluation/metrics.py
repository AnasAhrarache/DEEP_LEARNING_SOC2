"""Metrics of the project. docs/sections/01-models-evaluation.md explains each one and its limits.

Every metric is a function of a list of rows, so that the same bootstrap gives every confidence interval.
"""
from __future__ import annotations

import json
import random
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from cybersoc.models.client import clean_text
from cybersoc.shared.contracts import Alert, Analysis, GroundTruth, Investigation, MetricValue, Verdict

VERDICTS = tuple(v.value for v in Verdict)
NO_VERDICT = "none"  # invalid answer, or "out of scope" on a normal alert: always wrong
RESAMPLES = 2000
SEED = 42


# ---------- facts that can be checked in a text ----------
_TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?", re.IGNORECASE)
_FACT = re.compile(r"""
    CVE-\d{4}-\d+                                  # vulnerability
  | [\w.+-]+@[\w-]+(?:\.[\w-]+)+                   # e-mail address
  | \b[A-Za-z_][\w-]*(?:\.[\w-]+)+\b               # file, domain, or a user name such as m.tazi
  | \b(?=[A-Z0-9-]*[A-Z])[A-Z0-9]+(?:-[A-Z0-9]+)+\b  # host name such as WS-014
  | \b\d[\d.,:/-]*\d\b                             # number of two digits or more, IP address, time, date
""", re.VERBOSE)
_IGNORED = {"e.g", "i.e", "u.s"}


def facts(text: str) -> set[str]:
    """Values in a text that must come from the evidence: addresses, hosts, files, users, numbers."""
    found = set()
    for match in _FACT.findall(text):
        value = match.strip(".,:/-").lower()
        if value in _IGNORED or _TECHNIQUE.fullmatch(value) or len(value) < 2:
            continue
        found.add(re.sub(r"(?<=\d),(?=\d{3}\b)", "", value))
    return found


def supported(fact: str, evidence: str) -> bool:
    evidence = re.sub(r"(?<=\d),(?=\d{3}\b)", "", evidence.lower())
    return re.search(rf"(?<!\w){re.escape(fact)}(?!\w)", evidence) is not None


def _evidence(alert: Alert, extra: Mapping[str, str]) -> tuple[str, dict[str, str]]:
    """The text of the alert itself, and the text behind every id that a claim may cite."""
    head = "\n".join([alert.id, alert.source, alert.title, alert.description, *(e.id for e in alert.entities)])
    texts = {e.id: f"{e.id} {e.timestamp:%Y-%m-%d %H:%M:%S} {e.message} {json.dumps(e.fields, ensure_ascii=False)}"
             for e in alert.events}
    # The alert has an id in the prompt too. To cite it is vague, but it is not an invented id.
    return head, {alert.id: head} | texts | dict(extra)


# ---------- one row ----------
@dataclass(frozen=True)
class Row:
    """One alert, its label and the answer. `analysis` is None when the answer is invalid."""
    alert_id: str
    truth: GroundTruth
    analysis: Analysis | None
    claims: int = 0
    faithful_claims: int = 0
    hallucinated: bool = False
    # Only for the complete pipeline
    recall: float | None = None
    reciprocal_rank: float | None = None
    action_ok: bool | None = None
    tool_calls: int = 0
    tool_failures: int = 0
    timing: dict[str, float] = field(default_factory=dict)

    @property
    def predicted(self) -> str:
        if self.analysis is None or self.analysis.out_of_scope:
            return NO_VERDICT
        return self.analysis.verdict.value


def parse_analysis(text: str) -> Analysis | None:
    """The answer as it is, without any repair. None when it does not respect the contract."""
    try:
        return Analysis.model_validate_json(clean_text(text))
    except ValidationError:
        return None


def make_row(alert: Alert, truth: GroundTruth, analysis: Analysis | None, extra: Mapping[str, str] | None = None,
             **pipeline: Any) -> Row:
    """Score one answer. `extra` maps the id of each retrieved document to its text."""
    if analysis is None:
        return Row(alert.id, truth, None, **pipeline)
    head, texts = _evidence(alert, extra or {})
    faithful = 0
    for claim in analysis.claims:
        known = claim.source_ids and all(i in texts for i in claim.source_ids)
        if known and all(supported(f, "\n".join([head, *(texts[i] for i in claim.source_ids)]))
                         for f in facts(claim.text)):
            faithful += 1
    everything = "\n".join([head, *texts.values()])
    cited = {*analysis.evidence_ids, *(i for c in analysis.claims for i in c.source_ids)}
    told = facts(" ".join([analysis.summary, *(c.text for c in analysis.claims)]))
    hallucinated = bool(cited - texts.keys()) or any(not supported(f, everything) for f in told)
    return Row(alert.id, truth, analysis, len(analysis.claims), faithful, hallucinated, **pipeline)


def make_pipeline_row(alert: Alert, truth: GroundTruth, inv: Investigation) -> Row:
    k = inv.config.top_k
    recall = reciprocal_rank = None
    if truth.relevant_doc_ids and inv.config.retrieval_mode.value != "none":
        ranked = list(dict.fromkeys(i.id for i in inv.retrieved if i.kind != "threat_intel"))
        recall = recall_at_k(ranked, truth.relevant_doc_ids, k)
        reciprocal_rank = first_rank(ranked, truth.relevant_doc_ids)
    calls = [c for s in inv.steps for c in s.tool_calls]
    analysis = inv.analysis if inv.status != "failed" else None
    ttft = inv.metadata.get("ttft_ms") or []
    timing = {"latency_ms": inv.latency_ms} | ({"ttft_ms": float(ttft[0])} if ttft else {})
    acceptable = set(truth.acceptable_actions)
    return make_row(alert, truth, analysis, {i.id: f"{i.title}\n{i.text}" for i in inv.retrieved},
                    recall=recall, reciprocal_rank=reciprocal_rank,
                    action_ok=analysis is not None and bool(inv.actions) and all(a.type in acceptable
                                                                                 for a in inv.actions),
                    tool_calls=len(calls), tool_failures=sum(not c.ok for c in calls), timing=timing)


def recall_at_k(ranked: Sequence[str], relevant: Iterable[str], k: int) -> float:
    wanted = set(relevant)
    return len(wanted & set(ranked[:k])) / len(wanted)


def first_rank(ranked: Sequence[str], relevant: Iterable[str]) -> float:
    wanted = set(relevant)
    return next((1 / n for n, id_ in enumerate(ranked, 1) if id_ in wanted), 0.0)


# ---------- metrics over rows ----------
def _mean(values: Iterable[float]) -> float | None:
    values = list(values)
    return sum(values) / len(values) if values else None


def _in_scope(rows: Sequence[Row]) -> list[Row]:
    return [r for r in rows if not r.truth.out_of_scope]


def _macro(rows: Sequence[Row], part: str) -> float | None:
    """Precision, recall or F1 for each of the three verdicts, then their plain average."""
    rows = _in_scope(rows)
    pairs = [(r.truth.verdict.value, r.predicted) for r in rows]
    if not pairs:
        return None
    scores = []
    for verdict in VERDICTS:
        right = sum(t == p == verdict for t, p in pairs)
        predicted = sum(p == verdict for _, p in pairs)
        actual = sum(t == verdict for t, _ in pairs)
        precision = right / predicted if predicted else 0.0
        recall = right / actual if actual else 0.0
        f1 = 2 * precision * recall / (precision + recall) if right else 0.0
        scores.append({"precision": precision, "recall": recall, "f1": f1}[part])
    return sum(scores) / len(scores)


def _techniques(rows: Sequence[Row], exact: bool) -> float | None:
    def ids(values: Iterable[str]) -> set[str]:
        return {v.upper() if exact else v.upper().split(".")[0] for v in values}
    return _mean(r.analysis is not None and ids(r.analysis.technique_ids) == ids(r.truth.technique_ids)
                 for r in rows if r.truth.technique_ids)


def _ratio(rows: Sequence[Row], top: str, bottom: str) -> float | None:
    total = sum(getattr(r, bottom) for r in rows)
    return sum(getattr(r, top) for r in rows) / total if total else None


Metric = Callable[[Sequence[Any]], float | None]
QUALITY: dict[str, Metric] = {
    "accuracy": lambda rows: _mean(r.predicted == r.truth.verdict.value for r in _in_scope(rows)),
    "precision": lambda rows: _macro(rows, "precision"),
    "recall": lambda rows: _macro(rows, "recall"),
    "macro_f1": lambda rows: _macro(rows, "f1"),
    "severity_accuracy": lambda rows: _mean(r.predicted != NO_VERDICT and r.analysis.severity == r.truth.severity
                                            for r in _in_scope(rows)),
    "technique_accuracy": lambda rows: _techniques(rows, exact=False),
    "technique_accuracy_exact": lambda rows: _techniques(rows, exact=True),
    "valid_json_rate": lambda rows: _mean(r.analysis is not None for r in rows),
    "faithfulness": lambda rows: _ratio(rows, "faithful_claims", "claims"),
    "hallucination_rate": lambda rows: _mean(r.hallucinated for r in rows if r.analysis is not None),
    "out_of_scope_recognised": lambda rows: _mean(r.analysis is not None and r.analysis.out_of_scope
                                                  for r in rows if r.truth.out_of_scope),
    "wrong_out_of_scope_rate": lambda rows: _mean(r.analysis is not None and r.analysis.out_of_scope
                                                  for r in _in_scope(rows)),
}
PIPELINE: dict[str, Metric] = {
    "recall_at_k": lambda rows: _mean(r.recall for r in rows if r.recall is not None),
    "mrr": lambda rows: _mean(r.reciprocal_rank for r in rows if r.reciprocal_rank is not None),
    "action_correctness": lambda rows: _mean(r.action_ok for r in rows if r.action_ok is not None),
    "tool_failure_rate": lambda rows: _ratio(rows, "tool_failures", "tool_calls"),
    "latency_ms": lambda rows: _mean(r.timing["latency_ms"] for r in rows if "latency_ms" in r.timing),
    "ttft_ms": lambda rows: _mean(r.timing["ttft_ms"] for r in rows if "ttft_ms" in r.timing),
}
UNITS = {"latency_ms": "ms", "ttft_ms": "ms", "tokens_per_s": "tokens/s", "peak_gpu_mb": "MB"}


# ---------- speed ----------
def speed_groups(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, float]]:
    """Average the repeats of the same alert or batch first: the repeats are not independent measures."""
    groups: dict[Any, list[Mapping[str, Any]]] = {}
    for row in rows:
        groups.setdefault(row["item"], []).append(row)
    result = []
    for repeats in groups.values():
        values: dict[str, list[float]] = {"latency_ms": [], "ttft_ms": [], "tokens_per_s": []}
        for r in repeats:
            values["latency_ms"].append(r["latency_ms"])
            values["tokens_per_s"].append(tokens_per_second(r))
            if r.get("ttft_ms") is not None:
                values["ttft_ms"].append(r["ttft_ms"])
        result.append({k: sum(v) / len(v) for k, v in values.items() if v})
    return result


def tokens_per_second(row: Mapping[str, Any]) -> float:
    """New tokens divided by the whole time of the request, prompt included. For a batch, tokens of all its answers."""
    return row["completion_tokens"] / (row["latency_ms"] / 1000)


def _average_of(name: str) -> Metric:
    return lambda groups: _mean(g[name] for g in groups if name in g)


SPEED: dict[str, Metric] = {name: _average_of(name) for name in ("latency_ms", "ttft_ms", "tokens_per_s")}


# ---------- confidence intervals ----------
def _percentile(ordered: Sequence[float], share: float) -> float:
    position = share * (len(ordered) - 1)
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def _interval(values: list[float]) -> tuple[float, float]:
    values.sort()
    return _percentile(values, 0.025), _percentile(values, 0.975)


def _samples(n: int) -> Iterable[list[int]]:
    rng = random.Random(SEED)
    for _ in range(RESAMPLES):
        yield rng.choices(range(n), k=n)


def measure(rows: Sequence[Any], metrics: Mapping[str, Metric]) -> dict[str, MetricValue]:
    """Each metric with its 95% bootstrap interval: the alerts are drawn again with replacement 2,000 times."""
    values = {name: metric(rows) for name, metric in metrics.items()}
    values = {name: value for name, value in values.items() if value is not None}
    draws: dict[str, list[float]] = {name: [] for name in values}
    if len(rows) > 1:
        for sample in _samples(len(rows)):
            drawn = [rows[i] for i in sample]
            for name in values:
                value = metrics[name](drawn)
                if value is not None:
                    draws[name].append(value)
    result = {}
    for name, value in values.items():
        low, high = _interval(draws[name]) if draws[name] else (None, None)
        result[name] = MetricValue(value=value, ci_low=low, ci_high=high, unit=UNITS.get(name, ""))
    return result


def compare(first: Sequence[Row], second: Sequence[Row], names: Sequence[str]) -> dict[str, dict[str, Any]]:
    """Difference second - first on the same alerts. "supported" is true only if the 95% interval excludes 0."""
    a, b = {r.alert_id: r for r in first}, {r.alert_id: r for r in second}
    if a.keys() != b.keys():
        raise ValueError("The two runs do not cover the same alerts")
    ids = sorted(a)
    metrics = QUALITY | PIPELINE
    result: dict[str, dict[str, Any]] = {}
    draws: dict[str, list[float]] = {}
    for name in names:
        x, y = metrics[name]([a[i] for i in ids]), metrics[name]([b[i] for i in ids])
        if x is not None and y is not None:
            result[name], draws[name] = {"difference": y - x}, []
    for sample in _samples(len(ids)):
        rows_a, rows_b = [a[ids[i]] for i in sample], [b[ids[i]] for i in sample]
        for name in result:
            x, y = metrics[name](rows_a), metrics[name](rows_b)
            if x is not None and y is not None:
                draws[name].append(y - x)
    for name, entry in result.items():
        low, high = _interval(draws[name])
        entry |= {"ci_low": low, "ci_high": high, "supported": low > 0 or high < 0}
    return result
