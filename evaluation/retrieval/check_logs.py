#!/usr/bin/env python3
"""Does the SOC log search find past alerts of the same kind? Validation alerts only, no language model.

    python evaluation/retrieval/check_logs.py

The kind is the family of the title (login, network, email...), which the search also reads, so this is a check
that the search works, not a measure of its value for the verdict. Writes results/soc_logs.json.
"""
from __future__ import annotations

import json
import statistics
import tempfile
from pathlib import Path

from cybersoc.evaluation.alerts.scenarios import CATEGORIES
from cybersoc.rag.embedders import TEST_HASH, create_embedder
from cybersoc.rag.pipeline import ingest_logs, open_client, open_collection, preprocess, store
from cybersoc.rag.retriever import MIN_LOG_SIMILARITY, HybridRetriever
from cybersoc.shared.contracts import Alert, GroundTruth, RetrievalMode
from cybersoc.shared.factory import Settings

ROOT = Path(__file__).resolve().parents[2]
FAMILY = {title: name for name, (_, _, titles, _) in CATEGORIES.items() for title in titles}


def read(name: str) -> list[str]:
    lines = (ROOT / "data" / "alerts" / name).read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line.strip()]


def main() -> None:
    settings = Settings()
    if settings.embedding_model == TEST_HASH:
        raise SystemExit("The test embedder knows nothing about meaning: its numbers are not results.")
    alerts = [Alert.model_validate_json(line) for line in read("validation.jsonl")]
    skip = {t.alert_id for t in map(GroundTruth.model_validate_json, read("validation_labels.jsonl")) if t.out_of_scope}
    logs = ingest_logs(settings.knowledge_path)
    embedder = create_embedder(settings.embedding_model)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        client = open_client(folder)
        store(client, "logs", preprocess(logs, chunk_size=settings.chunk_size, chunk_overlap=settings.chunk_overlap),
              embedder)
        collection = open_collection(client, "logs")
        search = HybridRetriever(collection, lambda: embedder, None, logs=collection)
        summary, rows = {}, []
        for mode in (RetrievalMode.VECTOR, RetrievalMode.HYBRID):
            hits, scores, none = 0, [], 0
            for alert in alerts:
                if alert.id in skip:
                    continue
                found = search.similar_logs(alert, mode=mode)
                if not found:
                    none += 1
                    rows.append({"alert": alert.id, "mode": mode.value, "log": None})
                    continue
                same = FAMILY[found[0].title.split(": ", 1)[1]] == FAMILY[alert.title]
                hits += same
                scores.append(found[0].score)
                rows.append({"alert": alert.id, "mode": mode.value, "log": found[0].id, "same_kind": same,
                             "similarity": round(found[0].score, 3)})
            summary[mode.value] = {"alerts": len(alerts) - len(skip), "no_log_found": none, "same_kind": hits,
                                   "median_similarity": round(statistics.median(scores), 3) if scores else None}
    out = {"embedding_model": settings.embedding_model, "past_alerts": len(logs), "split": "validation",
           "minimum_similarity": MIN_LOG_SIMILARITY, "summary": summary, "rows": rows}
    (Path(__file__).parent / "results" / "soc_logs.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8",
                                                                     newline="\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
