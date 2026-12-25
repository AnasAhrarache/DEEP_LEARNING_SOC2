"""MLflow with local files in mlruns/. Tracking never blocks an experiment: on any error the run goes to a JSON file.

    MLFLOW_ALLOW_FILE_STORE=true mlflow ui --backend-store-uri mlruns      # needs the complete "mlflow" package

MLflow still supports plain files but no longer develops them. We keep them because the small package has no database.
"""
from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parents[3]
STORE = ROOT / "mlruns"
FALLBACK = ROOT / "var" / "mlflow_fallback.jsonl"
PROJECT = "cybersoc-models"


def track(name: str, *, params: Mapping[str, Any] | None = None, metrics: Mapping[str, float] | None = None,
          versions: Mapping[str, Any] | None = None, files: Sequence[Path] = (), key: str | None = None,
          store: Path = STORE, fallback: Path = FALLBACK) -> str:
    """Record one run. Return "mlflow", "exists", "file" or "none", and never raise.

    `versions` holds what makes the run reproducible: model, adapter, prompt, dataset, commit. They become tags.
    `key` identifies the result: a run with the same key is not recorded twice.
    """
    run = {"name": name, "params": _flat(params), "metrics": dict(metrics or {}), "tags": _flat(versions)}
    if key:
        run["tags"]["result_key"] = key
    try:
        return _mlflow(run, files, key, store)
    except Exception as exc:  # MLflow missing, disk full, damaged store...
        log.warning("MLflow is not usable (%s: %s). The run goes to %s", type(exc).__name__, exc, fallback)
    try:
        fallback.parent.mkdir(parents=True, exist_ok=True)
        with fallback.open("a", encoding="utf-8") as f:
            f.write(json.dumps(run | {"time": datetime.now(UTC).isoformat(timespec="seconds"),
                                      "files": [str(p) for p in files]}, ensure_ascii=False, default=str) + "\n")
        return "file"
    except Exception as exc:
        log.warning("The run could not be recorded at all: %s", exc)
        return "none"


def _mlflow(run: dict[str, Any], files: Sequence[Path], key: str | None, store: Path) -> str:
    os.environ.setdefault("MLFLOW_DISABLE_TELEMETRY", "true")
    os.environ.setdefault("MLFLOW_ALLOW_FILE_STORE", "true")
    os.environ.setdefault("GIT_PYTHON_REFRESH", "quiet")
    from mlflow import MlflowClient

    client = MlflowClient(tracking_uri=store.resolve().as_uri())
    found = client.get_experiment_by_name(PROJECT)
    experiment = found.experiment_id if found else client.create_experiment(PROJECT)
    if key and client.search_runs([experiment], f"tags.result_key = '{key}'", max_results=1):
        return "exists"
    run_id = client.create_run(experiment, run_name=run["name"], tags=run["tags"]).info.run_id
    for name, value in run["params"].items():
        client.log_param(run_id, name, value)
    for name, value in run["metrics"].items():
        client.log_metric(run_id, name, float(value))
    for path in files:
        client.log_artifact(run_id, str(path))
    client.set_terminated(run_id)
    return "mlflow"


def _flat(values: Mapping[str, Any] | None) -> dict[str, str]:
    return {k: v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)
            for k, v in (values or {}).items() if v is not None}
