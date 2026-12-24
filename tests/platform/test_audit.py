from __future__ import annotations

import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from cybersoc.audit.sink import SqliteAuditSink, entry_hash
from cybersoc.audit.verify import main as verify_main
from cybersoc.shared.contracts import AuditEvent


def _event(n: int = 0, **payload) -> AuditEvent:
    return AuditEvent(event_type="decision", actor="test", investigation_id="inv:1", payload={"n": n, **payload})


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "audit.db")


@pytest.fixture
def sink(path):
    sink = SqliteAuditSink(path)
    for n in range(5):
        sink.append(_event(n))
    return sink


def test_chain_is_valid_and_survives_reopening(sink, path):
    assert sink.verify()["valid"] and sink.verify()["entries"] == 5
    again = SqliteAuditSink(path)
    head = again.append(_event(5))
    assert again.verify() == {"valid": True, "entries": 6, "head": head, "problems": []}


def _tamper(path: str, *statements: str) -> None:
    with sqlite3.connect(path) as db:
        db.execute("DROP TRIGGER audit_no_update")
        db.execute("DROP TRIGGER audit_no_delete")
        for statement in statements:
            db.execute(statement)
    db.close()


@pytest.mark.parametrize("statements", [
    ["UPDATE audit_log SET payload = '{}' WHERE seq = 3"],
    ["UPDATE audit_log SET actor = 'someone' WHERE seq = 1"],
    ["DELETE FROM audit_log WHERE seq = 3"],
    ["DELETE FROM audit_log WHERE seq = 1"],
    ["DELETE FROM audit_log WHERE seq = 5"],  # the end of the log
    ["DELETE FROM audit_log"],
    ["UPDATE audit_log SET seq = 99 WHERE seq = 2", "UPDATE audit_log SET seq = 2 WHERE seq = 3",
     "UPDATE audit_log SET seq = 3 WHERE seq = 99"],
], ids=["changed", "changed-actor", "deleted", "deleted-first", "deleted-last", "deleted-all", "reordered"])
def test_tampering_is_detected(sink, path, statements):
    _tamper(path, *statements)
    result = sink.verify()
    assert not result["valid"] and result["problems"]
    assert verify_main(["--database", path]) == 1


def test_normal_statements_cannot_change_the_log(sink, path):
    with sqlite3.connect(path) as db:
        for statement in ("UPDATE audit_log SET actor = 'x'", "DELETE FROM audit_log"):
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                db.execute(statement)
    db.close()


def test_full_rewrite_needs_a_hash_kept_elsewhere(sink, path):
    """The documented limit: a rewritten chain is valid, unless the old head was saved elsewhere."""
    head = sink.verify()["head"]
    sink.append(_event(6))
    assert sink.verify(head)["valid"]
    _tamper(path)
    with sqlite3.connect(path) as db:
        db.row_factory = sqlite3.Row
        previous = "0" * 64
        for row in [dict(r) for r in db.execute("SELECT * FROM audit_log ORDER BY seq")]:
            row |= {"actor": "forged", "prev_hash": previous}
            previous = entry_hash(row)
            db.execute("UPDATE audit_log SET actor = 'forged', prev_hash = ?, hash = ? WHERE seq = ?",
                       (row["prev_hash"], previous, row["seq"]))
        db.execute("UPDATE audit_head SET hash = ?", (previous,))
    db.close()
    assert sink.verify()["valid"]
    assert not sink.verify(head)["valid"]
    assert verify_main(["--database", path, "--expected-head", head]) == 1


def test_secrets_are_redacted_before_storage(sink, path):
    sink.append(_event(prompt="login with password=Sup3rSecret!", **{"token": "abcdef123456"}))
    with sqlite3.connect(path) as db:
        stored = str(db.execute("SELECT * FROM audit_log").fetchall())
    db.close()
    assert "Sup3rSecret" not in stored and "abcdef123456" not in stored


def test_concurrent_threads(sink, path):
    other = SqliteAuditSink(path)
    with ThreadPoolExecutor(8) as pool:
        hashes = list(pool.map(lambda n: (sink if n % 2 else other).append(_event(n)), range(80)))
    assert len(set(hashes)) == 80
    assert sink.verify()["valid"] and sink.verify()["entries"] == 85


def test_concurrent_processes(sink, path):
    code = ("import sys; from cybersoc.audit.sink import SqliteAuditSink; "
            "from cybersoc.shared.contracts import AuditEvent; s = SqliteAuditSink(sys.argv[1]); "
            "[s.append(AuditEvent(event_type='x', actor='p')) for _ in range(20)]")
    processes = [subprocess.Popen([sys.executable, "-c", code, path]) for _ in range(3)]
    assert [p.wait(60) for p in processes] == [0, 0, 0]
    assert sink.verify()["valid"] and sink.verify()["entries"] == 65


def test_command(sink, path, tmp_path, capsys):
    assert verify_main(["--database", path]) == 0
    assert "OK: 5 entries" in capsys.readouterr().out
    assert verify_main(["--database", str(tmp_path / "missing.db")]) == 2
