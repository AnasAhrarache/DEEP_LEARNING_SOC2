"""The prompt used for training, evaluation and the smoke test of the server: one alert, no document."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable

from cybersoc.shared.contracts import Alert, Analysis, Message
from cybersoc.shared.prompt_rules import SOC_RULES, wrap_untrusted

PROMPT_VERSION = "alert-analysis.v2"
TASK = """Task: analyse one alert.
- verdict: "true_positive" if the events show harmful behaviour, "false_positive" if the activity is suspicious but \
authorised, "benign" if it is normal activity.
- severity: "low", "medium", "high" or "critical".
- technique_ids: a list of MITRE ATT&CK ids, the letter T and four digits, with the sub-technique if you are sure of it. \
An empty list if the events show no attack.
- evidence_ids: a list of the ids of the events that support the verdict.
- summary: at most 3 sentences.
- claims: a list of 1 to 3 short facts. Each one is an object with two keys: text (the fact) and source_ids \
(a list of the ids of its events).
- confidence: from 0 to 1.
- out_of_scope: true only if the events are too few to decide.
Keys, in this order: verdict, severity, technique_ids, evidence_ids, summary, claims, confidence, out_of_scope."""
SCHEMA = Analysis.model_json_schema()


def prompt_hash() -> str:
    return hashlib.sha256((SOC_RULES + TASK).encode()).hexdigest()[:12]


def alert_text(alert: Alert) -> str:
    parts = ["ALERT", wrap_untrusted(f"Source: {alert.source}\nTitle: {alert.title}\nDescription: {alert.description}",
                                     alert.id)]
    if alert.entities:
        parts += ["Entities:", wrap_untrusted("\n".join(e.id for e in alert.entities), f"{alert.id}/entities")]
    parts.append("Events:" if alert.events else "Events: none")
    for event in alert.events:
        fields = f"\nFields: {json.dumps(event.fields, ensure_ascii=False)}" if event.fields else ""
        parts.append(wrap_untrusted(f"{event.timestamp:%Y-%m-%d %H:%M:%S} {event.message}{fields}", event.id))
    return "\n".join(parts)


def build_messages(alert: Alert) -> list[Message]:
    return [Message(role="system", content=f"{SOC_RULES}\n\n{TASK}"),
            Message(role="user", content=alert_text(alert) + "\n\nAnswer with the JSON object only.")]


def shorten_alert(alert: Alert, fits: Callable[[Alert], bool]) -> Alert | None:
    """Cut the longest event texts until the alert fits, for training only. The answer is never cut.

    Return None when it cannot fit even with short texts.
    """
    if fits(alert):
        return alert
    for limit in (600, 450, 350, 250, 180, 120):
        def cut(text: str, limit: int = limit) -> str:
            return text if len(text) <= limit else text[:limit].rstrip() + "..."
        shorter = alert.model_copy(update={"events": [
            e.model_copy(update={"message": cut(e.message), "fields": {k: cut(v) for k, v in e.fields.items()}})
            for e in alert.events]})
        if fits(shorter):
            return shorter
    return None


def target_text(analysis: Analysis) -> str:
    """The expected answer of a training example, as compact JSON."""
    return json.dumps(analysis.model_dump(mode="json"), ensure_ascii=False, separators=(",", ":"))
