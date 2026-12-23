"""Investigations run in background workers, so a slow model never blocks the API."""
from __future__ import annotations

import json
import logging
import queue
import re
import threading
import uuid
from collections.abc import Callable
from typing import Any

from cybersoc.security.redaction import redact_text, redact_value
from cybersoc.shared.contracts import AgentStep, Alert, AuditEvent, Investigation, InvestigationConfig
from cybersoc.shared.factory import Runtime

from .database import Database, now

log = logging.getLogger(__name__)
TERMINAL = ("awaiting_approval", "completed", "failed")
_HIDDEN_METADATA = {"out_of_scope", "label", "labels", "ground_truth", "verdict", "severity",
                    "technique_ids", "evidence_ids", "acceptable_actions"}
_VERDICT_TEXT = re.compile(r"\b(verdict|severity)\s*[=:]\s*\w+", re.IGNORECASE)


class Conflict(Exception):
    """The request is valid but the current state does not allow it."""


def mock_backends(runtime: Runtime) -> list[str]:
    s = runtime.settings
    names = ("model", "retriever", "graph", "engine", "guard", "audit")
    return [n for n in names if getattr(s, f"{n}_backend") == "mock"]


def alert_view(alert: Alert) -> dict[str, Any]:
    """What a person may see: secrets are redacted and label-like metadata is left out."""
    data = alert.model_dump(mode="json")
    for key in ("title", "description", "events"):
        data[key] = redact_value(data[key])
    data["metadata"] = redact_value({k: v for k, v in alert.metadata.items()
                                     if k.lower() not in _HIDDEN_METADATA})
    return data


def outcome(result: dict[str, Any] | None) -> dict[str, Any] | None:
    """out_of_scope is read first. Its placeholder verdict and severity never leave the server."""
    analysis = (result or {}).get("analysis")
    if not analysis:
        return None
    if analysis["out_of_scope"]:
        return {"kind": "out_of_scope"}
    return {"kind": "verdict", "verdict": analysis["verdict"], "severity": analysis["severity"]}


def _source_index(alert: Alert, result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Describe every cited id. An id that is in neither the alert nor the evidence is marked unknown."""
    known: dict[str, dict[str, Any]] = {}
    for event in alert.events:
        known[event.id] = {"kind": "event", "title": redact_text(event.message)[0], "known": True}
    for item in result["retrieved"]:
        known[item["id"]] = {"kind": item["kind"], "title": item["title"], "known": True}
    analysis = result.get("analysis") or {}
    cited = [*analysis.get("evidence_ids", []),
             *(i for claim in analysis.get("claims", []) for i in claim["source_ids"])]
    for source_id in cited:
        known.setdefault(source_id, {"kind": source_id.split(":")[0], "title": "", "known": False})
    return known


def _clean_result(inv: Investigation) -> dict[str, Any]:
    data = inv.model_dump(mode="json")
    for key in ("analysis", "risk", "retrieved", "steps", "error", "metadata"):
        data[key] = redact_value(data[key])
    for node in data["graph"]["nodes"]:
        node["properties"] = redact_value(node["properties"])
    return data


class InvestigationService:
    def __init__(self, db: Database, runtime: Runtime, alerts: dict[str, Alert], *, workers: int = 1,
                 max_queue: int = 50) -> None:
        self._db = db
        self._runtime = runtime
        self._alerts = alerts
        self._max_queue = max_queue
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._start_lock = threading.Lock()
        self._threads = [threading.Thread(target=self._work, name=f"investigation-{n}", daemon=True)
                         for n in range(workers)]

    # ---------- life cycle ----------
    def recover(self) -> None:
        with self._db.connect() as db:
            db.execute("UPDATE investigations SET status = 'failed', finished_at = ?, "
                       "error = 'Interrupted by a restart of the application. Start it again.' "
                       "WHERE status IN ('queued', 'running')", (now(),))
            rows = db.execute("SELECT DISTINCT alert_json FROM investigations "
                              "WHERE status IN ('awaiting_approval', 'completed')").fetchall()
        for row in rows:  # an in-memory graph is empty after a restart
            try:
                self._runtime.graph.add_alert(Alert.model_validate_json(row["alert_json"]))
            except Exception:
                log.exception("Could not reload an alert into the graph")
                break

    def start_workers(self) -> None:
        for thread in self._threads:
            thread.start()

    def stop_workers(self) -> None:
        for _ in self._threads:
            self._queue.put(None)

    # ---------- commands ----------
    def start(self, alert: Alert, config: InvestigationConfig, username: str) -> str:
        inv_id = f"inv:{alert.id.split(':')[-1]}-{uuid.uuid4().hex[:8]}"
        with self._start_lock, self._db.connect() as db:
            active = db.execute("SELECT alert_id FROM investigations WHERE status IN "
                                "('queued', 'running')").fetchall()
            if any(r["alert_id"] == alert.id for r in active):
                raise Conflict("An investigation of this alert is already in progress")
            if len(active) >= self._max_queue:
                raise Conflict("Too many investigations are waiting. Try again later")
            db.execute("INSERT INTO investigations (id, alert_id, alert_json, config_json, status, created_by, "
                       "created_at, is_mock) VALUES (?, ?, ?, ?, 'queued', ?, ?, ?)",
                       (inv_id, alert.id, alert.model_dump_json(), config.model_dump_json(), username, now(),
                        int(bool(mock_backends(self._runtime)))))
        try:
            self._runtime.audit.append(AuditEvent(
                event_type="investigation", actor=username, investigation_id=inv_id,
                payload={"status": "requested", "alert_id": alert.id, "config": config.model_dump(mode="json")}))
        except Exception as exc:
            self._finish(inv_id, None, f"The audit log is not writable: {exc}")
            raise
        self._queue.put(inv_id)
        return inv_id

    def _work(self) -> None:
        while (inv_id := self._queue.get()) is not None:
            try:
                self._run(inv_id)
            except Exception as exc:
                log.exception("Investigation %s failed", inv_id)
                self._finish(inv_id, None, f"{type(exc).__name__}: {exc}")

    def _run(self, inv_id: str) -> None:
        with self._db.connect() as db:
            row = db.execute("SELECT * FROM investigations WHERE id = ?", (inv_id,)).fetchone()
            db.execute("UPDATE investigations SET status = 'running', started_at = ? WHERE id = ?",
                       (now(), inv_id))
        alert = Alert.model_validate_json(row["alert_json"])

        def on_step(step: AgentStep) -> None:
            data = redact_value(step.model_dump(mode="json"))
            # A step can finish before we know that the analysis is out of scope, so its text must not
            # announce a verdict: the result does that.
            data["summary"] = _VERDICT_TEXT.sub(r"\1 in the result", data["summary"])
            with self._db.connect() as db:
                db.execute("INSERT INTO steps (investigation_id, step_json) VALUES (?, ?)",
                           (inv_id, json.dumps(data)))

        raw = self._runtime.engine.investigate(
            alert, InvestigationConfig.model_validate_json(row["config_json"]), on_step=on_step)
        # Another section produced this object: validate it again, strictly, before using it.
        inv = Investigation.model_validate(raw.model_dump())
        if inv.alert_id != alert.id:
            raise ValueError("The engine answered for another alert")
        self._finish(inv_id, inv, inv.error if inv.status == "failed" else None)

    def _finish(self, inv_id: str, inv: Investigation | None, error: str | None) -> None:
        failed = inv is None or inv.status == "failed"
        actions = [] if failed else inv.actions
        status = "failed" if failed else ("awaiting_approval" if actions else "completed")
        result = _clean_result(inv) if inv else None
        if failed:
            error = redact_text(error or "The engine reported a failure without a reason")[0]
        self._runtime.audit.append(AuditEvent(
            event_type="investigation", actor="application", investigation_id=inv_id,
            payload={"status": status, "error": error, "outcome": outcome(result),
                     "engine_investigation_id": inv.id if inv else None,
                     "actions": [a.model_dump(mode="json") for a in actions]}))
        with self._db.connect() as db:
            db.execute("UPDATE investigations SET status = ?, finished_at = ?, engine_id = ?, result_json = ?, "
                       "error = ? WHERE id = ?",
                       (status, now(), inv.id if inv else None, json.dumps(result) if result else None,
                        error, inv_id))
            db.executemany("INSERT INTO actions (uid, investigation_id, action_json, state, created_at) "
                           "VALUES (?, ?, ?, 'proposed', ?)",
                           [(uuid.uuid4().hex, inv_id, a.model_dump_json(), now()) for a in actions])

    # ---------- queries ----------
    def get(self, inv_id: str) -> dict[str, Any] | None:
        with self._db.connect() as db:
            row = db.execute("SELECT * FROM investigations WHERE id = ?", (inv_id,)).fetchone()
        return self._view(dict(row), full=True) if row else None

    def history(self, alert_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._db.connect() as db:
            rows = db.execute("SELECT * FROM investigations WHERE (? IS NULL OR alert_id = ?) "
                              "ORDER BY created_at DESC LIMIT ?", (alert_id, alert_id, limit)).fetchall()
        return [self._view(dict(r), full=False) for r in rows]

    def latest_by_alert(self) -> dict[str, dict[str, Any]]:
        with self._db.connect() as db:
            rows = db.execute("SELECT * FROM investigations ORDER BY created_at").fetchall()
        return {r["alert_id"]: self._view(dict(r), full=False) for r in rows}

    def steps(self, inv_id: str, after: int = 0) -> list[tuple[int, dict[str, Any]]]:
        with self._db.connect() as db:
            rows = db.execute("SELECT n, step_json FROM steps WHERE investigation_id = ? AND n > ? ORDER BY n",
                              (inv_id, after)).fetchall()
        return [(r["n"], json.loads(r["step_json"])) for r in rows]

    def status(self, inv_id: str) -> str | None:
        with self._db.connect() as db:
            row = db.execute("SELECT status FROM investigations WHERE id = ?", (inv_id,)).fetchone()
        return row["status"] if row else None

    def audit_ids(self, inv_id: str) -> list[str]:
        """The engine writes audit entries under its own id: return both."""
        with self._db.connect() as db:
            row = db.execute("SELECT engine_id FROM investigations WHERE id = ?", (inv_id,)).fetchone()
        return [inv_id, *([row["engine_id"]] if row and row["engine_id"] else [])]

    def _view(self, row: dict[str, Any], *, full: bool) -> dict[str, Any]:
        result = json.loads(row["result_json"]) if row["result_json"] else None
        view = {k: row[k] for k in ("id", "alert_id", "status", "created_by", "created_at", "started_at",
                                    "finished_at", "error")}
        view |= {"is_mock": bool(row["is_mock"]), "outcome": outcome(result),
                 "model": (result or {}).get("model", ""), "latency_ms": (result or {}).get("latency_ms", 0)}
        if not full:
            return view
        view["config"] = json.loads(row["config_json"])
        view["steps"] = [step for _, step in self.steps(row["id"])]
        view["analysis"] = view["risk"] = view["graph"] = None
        view["retrieved"], view["sources"] = [], {}
        if result:
            view["sources"] = _source_index(Alert.model_validate_json(row["alert_json"]), result)
            view["analysis"], view["risk"] = result["analysis"], result["risk"]
            view["retrieved"], view["graph"] = result["retrieved"], result["graph"]
            if view["analysis"] and view["analysis"]["out_of_scope"]:
                view["analysis"] = {"out_of_scope": True, "summary": view["analysis"]["summary"]}
                view["risk"] = None
        return view


def load_jsonl(path: str, parse: Callable[[str], Any]) -> list[Any]:
    items = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if line.strip():
                try:
                    items.append(parse(line))
                except ValueError as exc:
                    raise ValueError(f"{path}, line {number}: {exc}") from exc
    return items
