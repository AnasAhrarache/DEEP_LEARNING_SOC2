#!/usr/bin/env python3
"""Write data/knowledge/soc_logs.json: the logs of past alerts, for the RAG.

    python scripts/knowledge/build_logs.py

- Only alerts of the TRAINING set are used. A validation or test alert must never be in the knowledge base.
- One alert per scenario or public recording, because the others differ only by names and times.
- Only the title and the events are kept. The labels are read to know the scenario, and none of them is written:
  no verdict, no severity, no technique.
"""
from __future__ import annotations

import json
from pathlib import Path

from cybersoc.shared.contracts import Alert, GroundTruth

ROOT = Path(__file__).resolve().parents[2]
ALERTS, OUT = ROOT / "data" / "alerts", ROOT / "data" / "knowledge" / "soc_logs.json"


def build() -> list[dict[str, str]]:
    def read(name: str) -> list[str]:
        return [line for line in (ALERTS / name).read_text(encoding="utf-8").splitlines() if line.strip()]
    labels = {t.alert_id: t for t in map(GroundTruth.model_validate_json, read("train_labels.jsonl"))}
    seen, rows = set(), []
    for alert in map(Alert.model_validate_json, read("train.jsonl")):
        label = labels[alert.id]
        if label.out_of_scope or not alert.events or label.label_source in seen:
            continue
        seen.add(label.label_source)
        lines = [e.message + "".join(f" {k}={v}" for k, v in e.fields.items()) for e in alert.events]
        rows.append({"id": alert.id, "kind": "log", "title": f"Past incident, not this alert: {alert.title}",
                     "text": "\n".join(lines), "source": "alert_log"})
    return rows


if __name__ == "__main__":
    documents = build()
    OUT.write_text("[\n" + ",\n".join(json.dumps(d, ensure_ascii=False, sort_keys=True) for d in documents) + "\n]\n",
                   encoding="utf-8", newline="\n")
    print(f"{len(documents)} past alerts written to {OUT.relative_to(ROOT)}")
