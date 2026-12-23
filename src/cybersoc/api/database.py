"""SQLite storage of the application. The audit log keeps its own tables in the same file."""
from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('analyst', 'approver'))
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY, alert_id TEXT NOT NULL, alert_json TEXT NOT NULL, config_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued','running','awaiting_approval','completed','failed')),
    created_by TEXT NOT NULL, created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
    engine_id TEXT, result_json TEXT, error TEXT, is_mock INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS investigations_alert ON investigations (alert_id, created_at);
CREATE TABLE IF NOT EXISTS steps (
    n INTEGER PRIMARY KEY AUTOINCREMENT, investigation_id TEXT NOT NULL REFERENCES investigations,
    step_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS steps_investigation ON steps (investigation_id, n);
CREATE TABLE IF NOT EXISTS actions (
    uid TEXT PRIMARY KEY, investigation_id TEXT NOT NULL REFERENCES investigations,
    action_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('proposed','approved','rejected','executing','executed','failed')),
    created_at TEXT NOT NULL, decided_by TEXT, decided_at TEXT, comment TEXT,
    approved_hash TEXT, approval_seal TEXT, expires_at TEXT,
    executed_by TEXT, finished_at TEXT, before_json TEXT, after_json TEXT, error TEXT
);
CREATE INDEX IF NOT EXISTS actions_investigation ON actions (investigation_id);
CREATE TABLE IF NOT EXISTS simulation (id INTEGER PRIMARY KEY CHECK (id = 1), state_json TEXT NOT NULL);
"""


def now() -> str:
    return datetime.now(tz=UTC).isoformat()


class Database:
    def __init__(self, path: str) -> None:
        if path == ":memory:":
            raise ValueError("The application needs a database file, not :memory:")
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(_SCHEMA)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """One connection per use, so any thread can call it. Commits at the end, or rolls back."""
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()
