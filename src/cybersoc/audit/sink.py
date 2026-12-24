"""Append-only, hash-chained audit log in SQLite.

Each entry stores the hash of the previous one, so a changed, deleted or reordered entry breaks the
chain. Limit: someone who can rewrite the whole database can also compute a new valid chain. Only a
copy of the last hash kept somewhere else (see `verify --expected-head`) can reveal that.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cybersoc.security.redaction import Redactor
from cybersoc.shared.contracts import AuditEvent

GENESIS = "0" * 64
_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    investigation_id TEXT,
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS audit_investigation ON audit_log (investigation_id);
CREATE TABLE IF NOT EXISTS audit_head (
    id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL, hash TEXT NOT NULL
);
INSERT OR IGNORE INTO audit_head VALUES (1, 0, '{GENESIS}');
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""
_COLUMNS = "seq, timestamp, event_type, actor, investigation_id, payload, prev_hash, hash"


def entry_hash(row: dict[str, Any]) -> str:
    body = json.dumps([row[k] for k in ("seq", "timestamp", "event_type", "actor", "investigation_id",
                                        "payload", "prev_hash")], ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


class SqliteAuditSink:
    def __init__(self, database_path: str, redactor: Redactor | None = None) -> None:
        self._redact = (redactor or Redactor()).value
        self._path = database_path
        self._lock = threading.RLock()
        self._memory = (sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
                        if database_path == ":memory:" else None)
        if self._memory is None:
            Path(database_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            if self._memory is None:
                db.execute("PRAGMA journal_mode=WAL")
            db.executescript(_SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self._memory is not None:
            with self._lock:
                yield self._memory
            return
        db = sqlite3.connect(self._path, timeout=30, isolation_level=None)
        try:
            yield db
        finally:
            db.close()

    def append(self, event: AuditEvent) -> str:
        row: dict[str, Any] = {
            "event_type": self._redact(event.event_type),
            "actor": self._redact(event.actor),
            "investigation_id": event.investigation_id,
            "payload": json.dumps(self._redact(event.model_dump(mode="json")["payload"]),
                                  ensure_ascii=False, sort_keys=True),
        }
        with self._connect() as db:
            # The write lock is taken before the last hash is read: two writers, in threads or in
            # separate processes, can never extend the same entry.
            db.execute("BEGIN IMMEDIATE")
            try:
                last_seq, last_hash = db.execute("SELECT seq, hash FROM audit_head").fetchone()
                row |= {"seq": last_seq + 1, "prev_hash": last_hash,
                        "timestamp": datetime.now(tz=UTC).isoformat()}
                row["hash"] = entry_hash(row)
                db.execute(f"INSERT INTO audit_log ({_COLUMNS}) VALUES (:seq, :timestamp, :event_type, :actor, "
                           ":investigation_id, :payload, :prev_hash, :hash)", row)
                db.execute("UPDATE audit_head SET seq = ?, hash = ?", (row["seq"], row["hash"]))
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        return row["hash"]

    def entries(self, *, investigation_ids: list[str] | None = None, event_type: str | None = None,
                limit: int = 100, before: int | None = None) -> list[dict[str, Any]]:
        """Newest first."""
        where, args = ["1=1"], []
        if investigation_ids:
            where.append(f"investigation_id IN ({','.join('?' * len(investigation_ids))})")
            args += investigation_ids
        if event_type:
            where.append("event_type = ?")
            args.append(event_type)
        if before:
            where.append("seq < ?")
            args.append(before)
        with self._connect() as db:
            rows = db.execute(f"SELECT {_COLUMNS} FROM audit_log WHERE {' AND '.join(where)} "
                              "ORDER BY seq DESC LIMIT ?", [*args, limit]).fetchall()
        result = [dict(zip(_COLUMNS.split(", "), r, strict=True)) for r in rows]
        for row in result:
            try:
                row["payload"] = json.loads(row["payload"])
            except ValueError:  # only possible after tampering: still show the entry
                row["payload"] = {"unreadable": row["payload"]}
        return result

    def verify(self, expected_head: str | None = None) -> dict[str, Any]:
        """Recompute the chain. `expected_head` is a hash that was saved elsewhere earlier."""
        problems: list[str] = []
        previous, count, anchor_found = GENESIS, 0, expected_head in (None, GENESIS)
        with self._connect() as db:
            db.execute("BEGIN")
            try:
                head_row = db.execute("SELECT seq, hash FROM audit_head").fetchone()
                for raw in db.execute(f"SELECT {_COLUMNS} FROM audit_log ORDER BY seq"):
                    row = dict(zip(_COLUMNS.split(", "), raw, strict=True))
                    count += 1
                    if len(problems) < 20:
                        if row["seq"] != count:
                            problems.append(f"Entry {row['seq']}: expected number {count} (missing or reordered)")
                            count = row["seq"]
                        if row["prev_hash"] != previous:
                            problems.append(f"Entry {row['seq']}: does not follow the previous entry")
                        if entry_hash(row) != row["hash"]:
                            problems.append(f"Entry {row['seq']}: content does not match its hash")
                    previous = row["hash"]
                    anchor_found = anchor_found or row["hash"] == expected_head
            finally:
                db.execute("COMMIT")
        if head_row is None or tuple(head_row) != (count, previous):
            problems.append("The last entries are missing: the recorded head does not match the log")
        if not anchor_found:
            problems.append("The expected hash is not in the log: the log was rewritten or cut")
        return {"valid": not problems, "entries": count, "head": previous, "problems": problems}
