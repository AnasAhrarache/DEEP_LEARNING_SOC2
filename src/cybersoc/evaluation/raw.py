"""Raw results: one JSON Lines file per experiment, saved after every alert, so that a stopped run can resume.

    {"kind": "meta", ...}        first line: configuration, hardware, versions, commit
    {"kind": "prediction", ...}  one answer to one alert
    {"kind": "speed", ...}       one timed answer or batch
    {"kind": "end", ...}         last line, only when the run is complete
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cybersoc.shared.contracts import Alert, GroundTruth

ROOT = Path(__file__).resolve().parents[3]
ALERTS = ROOT / "data" / "alerts"
RESULTS = ROOT / "results"
RAW = RESULTS / "raw"
_SAME = ("experiment_id", "split", "config", "dataset", "prompt", "hardware", "backends")  # may not change on resume


class RawError(RuntimeError):
    pass


def git_commit() -> str:
    """The commit of the code, with "-dirty" when tracked files were changed after it."""
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, timeout=20,
                              check=True).stdout.strip()
    try:
        changed = git("status", "--porcelain", "--untracked-files=no", "--", ".", ":!results")
        return git("rev-parse", "HEAD") + ("-dirty" if changed else "")
    except (OSError, subprocess.SubprocessError):
        return os.environ.get("CYBERSOC_GIT_COMMIT", "")


def file_hash(*paths: Path) -> str:
    digest = hashlib.sha256()
    for path in paths:
        digest.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()[:16]


def load_split(split: str, folder: Path = ALERTS) -> tuple[list[Alert], dict[str, GroundTruth], str]:
    """Return the alerts, their labels by alert id, and a hash of both files."""
    files = folder / f"{split}.jsonl", folder / f"{split}_labels.jsonl"
    alerts, labels = ([json.loads(line) for line in f.read_text(encoding="utf-8").splitlines() if line.strip()]
                      for f in files)
    truth = {x["alert_id"]: GroundTruth(**x) for x in labels}
    return [Alert(**x) for x in alerts], truth, file_hash(*files)


def read_rows(path: Path) -> list[dict[str, Any]]:
    """Read a raw file. A last line cut by a crash or a power loss is ignored."""
    rows = []
    lines = path.read_bytes().split(b"\n")
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except ValueError as exc:
            if number == len(lines):
                break
            raise RawError(f"{path}, line {number} is damaged") from exc
    return rows


class RawFile:
    def __init__(self, path: Path, meta: dict[str, Any]) -> None:
        self.path = path
        self.rows: list[dict[str, Any]] = []
        meta = {"kind": "meta", **json.loads(json.dumps(meta)), "git_commit": git_commit(),
                "started_at": datetime.now(UTC).isoformat(timespec="seconds")}
        old = read_rows(path) if path.exists() else []
        if not old:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"")
            self.meta = meta
            self._append(meta)
            return
        self.meta = old[0]
        changed = [k for k in _SAME if self.meta.get(k) != meta.get(k)]
        if changed:
            raise RawError(f"{path} was made with a different {', '.join(changed)}. "
                           "Move that file away to start again: two setups must not be mixed.")
        self.rows = old[1:]
        data = path.read_bytes()
        if not data.endswith(b"\n"):  # drop the line that was cut
            with path.open("r+b") as f:
                f.truncate(data.rfind(b"\n") + 1)

    @property
    def finished(self) -> bool:
        return bool(self.rows) and self.rows[-1]["kind"] == "end"

    def of_kind(self, kind: str) -> list[dict[str, Any]]:
        return [r for r in self.rows if r["kind"] == kind]

    def done(self, kind: str, *keys: str) -> set[Any]:
        """The keys already saved, for example done("prediction", "alert_id")."""
        found = (tuple(r.get(k) for k in keys) for r in self.of_kind(kind))
        return {f[0] if len(keys) == 1 else f for f in found}

    def add(self, kind: str, **row: Any) -> None:
        full = {"kind": kind, **row}
        self._append(full)
        self.rows.append(full)

    def finish(self, **facts: Any) -> None:
        self.add("end", **facts, ended_at=datetime.now(UTC).isoformat(timespec="seconds"))

    def _append(self, row: dict[str, Any]) -> None:
        with self.path.open("ab") as f:
            f.write(json.dumps(row, ensure_ascii=False).encode() + b"\n")
            f.flush()
            os.fsync(f.fileno())


def mark_not_run(folder: Path, experiment_ids: Iterable[str], reason: str) -> None:
    """Record why an experiment could not run. The report shows this reason."""
    folder.mkdir(parents=True, exist_ok=True)
    for id_ in experiment_ids:
        (folder / f"{id_}.not_run.json").write_text(json.dumps({"reason": reason}, ensure_ascii=False) + "\n",
                                                    encoding="utf-8")
