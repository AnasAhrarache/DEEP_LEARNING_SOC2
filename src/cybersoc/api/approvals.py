"""Human approval and execution. This is the only path from a proposed action to the sandbox.

    proposed -> approved -> executing -> executed | failed
    proposed -> rejected
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import sqlite3
import threading
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from cybersoc.sandbox.runner import (
    Sandbox,
    SimState,
    expected_state,
    state_changes,
)
from cybersoc.security.policy import SecurityPolicy, check_action, check_analysis_scope
from cybersoc.security.redaction import Redactor
from cybersoc.shared.contracts import ActionCheck, Alert, Analysis, AuditEvent, ProposedAction
from cybersoc.shared.factory import Runtime

from .auth import User
from .database import Database, now

log = logging.getLogger(__name__)
_SELECT = ("SELECT a.*, i.alert_id, i.alert_json, i.result_json, i.is_mock FROM actions a "
           "JOIN investigations i ON i.id = a.investigation_id ")


class Refused(Exception):
    """The action may not be approved, rejected or executed. Nothing was changed."""


class NotFound(Exception):
    pass


def action_hash(row: Any) -> str:
    """Identifies exactly one action: any change of type, target, reason or alert changes the hash."""
    body = json.dumps({"uid": row["uid"], "investigation_id": row["investigation_id"],
                       "alert_id": row["alert_id"], "action": json.loads(row["action_json"])},
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


class ApprovalService:
    def __init__(self, db: Database, runtime: Runtime, sandbox: Sandbox, policy: SecurityPolicy,
                 alerts: Iterable[Alert], *, approval_minutes: float = 15) -> None:
        self._db = db
        self._runtime = runtime
        self._sandbox = sandbox
        self._policy = policy
        self._redact = Redactor(policy.sensitive_fields).text
        self._validity = timedelta(minutes=approval_minutes)
        self._execution_lock = threading.Lock()
        # Known only to this process: writing "approved" in the database file is not enough to execute.
        self._key = secrets.token_bytes(32)
        entities = [e for alert in alerts for e in alert.entities]
        self._initial = SimState(hosts={e.value: "connected" for e in entities if e.type == "host"},
                                 users={e.value: "enabled" for e in entities if e.type == "user"})

    def recover(self) -> None:
        with self._db.connect() as db:
            db.execute("UPDATE actions SET state = 'failed', finished_at = ?, "
                       "error = 'Interrupted by a restart. The simulated state was not changed.' "
                       "WHERE state = 'executing'", (now(),))
            # Approvals are sealed with a key that disappears with the process.
            db.execute("UPDATE actions SET expires_at = ? WHERE state = 'approved' AND expires_at > ?",
                       (now(), now()))

    # ---------- checks ----------
    def _check(self, row: sqlite3.Row) -> ActionCheck:
        """Complete policy, always from the stored investigation and never from the browser."""
        action = ProposedAction.model_validate_json(row["action_json"])
        alert = Alert.model_validate_json(row["alert_json"])
        result = json.loads(row["result_json"]) if row["result_json"] else {}
        analysis = Analysis.model_validate(result["analysis"]) if result.get("analysis") else None
        checks = [check_analysis_scope(analysis, action),
                  check_action(self._policy, alert, action),  # holds even with a mock guard
                  self._runtime.guard.validate_action(alert, action)]
        proposed = [ProposedAction.model_validate(a) for a in result.get("actions", [])]
        if action not in proposed:
            checks.append(ActionCheck(valid=False, reasons=[
                "The action is not the one proposed by the investigation"]))
        reasons = list(dict.fromkeys(r for c in checks if not c.valid for r in c.reasons or ["Refused"]))
        return ActionCheck(valid=all(c.valid for c in checks), reasons=reasons)

    def _seal(self, row: Any, digest: str, approver: str, expires_at: str) -> str:
        message = "|".join([row["uid"], digest, approver, expires_at])
        return hmac.new(self._key, message.encode(), hashlib.sha256).hexdigest()

    def _audit(self, event_type: str, user: User, row: Any, **payload: Any) -> None:
        self._runtime.audit.append(AuditEvent(
            event_type=event_type, actor=user.username, investigation_id=row["investigation_id"],
            payload={"action_uid": row["uid"], "action": json.loads(row["action_json"]), **payload}))

    def _refuse(self, event_type: str, user: User, row: Any, reason: str) -> Refused:
        self._audit(event_type, user, row, decision="refused", reason=reason)
        return Refused(reason)

    def _row(self, uid: str) -> sqlite3.Row:
        with self._db.connect() as db:
            row = db.execute(_SELECT + "WHERE a.uid = ?", (uid,)).fetchone()
        if row is None:
            raise NotFound("Unknown action")
        return row

    def _move(self, uid: str, old: str, new: str, **values: Any) -> bool:
        """Atomic transition: false when the action was no longer in the state `old`."""
        columns = "".join(f", {name} = ?" for name in values)  # names come from this file only
        with self._db.connect() as db:
            return db.execute(f"UPDATE actions SET state = ?{columns} WHERE uid = ? AND state = ?",
                              (new, *values.values(), uid, old)).rowcount == 1

    # ---------- decisions ----------
    def _decision(self, uid: str, user: User, comment: str) -> tuple[sqlite3.Row, str]:
        row = self._row(uid)
        if user.role != "approver":
            raise self._refuse("approval", user, row, "Only an approver can decide")
        comment = self._redact(comment.strip())
        if not comment:
            raise Refused("A comment is required")
        if row["state"] != "proposed":
            raise Refused(f"The action is already {row['state']}")
        return row, comment

    def approve(self, uid: str, user: User, comment: str, seen_hash: str) -> dict[str, Any]:
        row, comment = self._decision(uid, user, comment)
        digest = action_hash(row)
        if not hmac.compare_digest(digest.encode(), seen_hash.encode()):
            raise self._refuse("approval", user, row, "The action is not the one that was displayed")
        check = self._check(row)
        if not check.valid:
            raise self._refuse("approval", user, row, "; ".join(check.reasons))
        expires_at = (datetime.now(tz=UTC) + self._validity).isoformat()
        if not self._move(uid, "proposed", "approved", decided_by=user.username, decided_at=now(),
                          comment=comment, approved_hash=digest, expires_at=expires_at,
                          approval_seal=self._seal(row, digest, user.username, expires_at)):
            raise Refused("Someone else decided at the same time")
        try:
            self._audit("approval", user, row, decision="approved", comment=comment, action_hash=digest,
                        expires_at=expires_at)
        except Exception:  # an approval that is not in the log must not exist
            self._move(uid, "approved", "proposed", decided_by=None, decided_at=None, comment=None,
                       approved_hash=None, expires_at=None, approval_seal=None)
            raise
        return self.get(uid)

    def reject(self, uid: str, user: User, comment: str) -> dict[str, Any]:
        row, comment = self._decision(uid, user, comment)
        if not self._move(uid, "proposed", "rejected", decided_by=user.username, decided_at=now(),
                          comment=comment):
            raise Refused("Someone else decided at the same time")
        self._audit("approval", user, row, decision="rejected", comment=comment)
        self._close_investigation(row["investigation_id"])
        return self.get(uid)

    # ---------- execution ----------
    def execute(self, uid: str, user: User) -> dict[str, Any]:
        row = self._row(uid)
        if user.role != "approver":
            raise self._refuse("execution", user, row, "Only an approver can execute")
        if row["state"] != "approved":
            raise self._refuse("execution", user, row, f"The action is {row['state']}, not approved")
        if row["expires_at"] <= now():
            raise self._refuse("execution", user, row, "The approval has expired")
        self._sandbox.check()  # raises SandboxUnavailable: the approval stays usable until it expires
        with self._execution_lock:
            if not self._move(uid, "approved", "executing", executed_by=user.username):
                raise Refused("The action is already being executed or was executed")
            error, before, after = None, None, None
            try:
                row = self._row(uid)  # read again: this exact row is checked and executed
                self._last_check(row)
                self._audit("execution", user, row, status="started")
                action = ProposedAction.model_validate_json(row["action_json"])
                before = self._state(action)
                after = self._sandbox.run(action.type.value, action.target_id, self._reference(uid), before)
                with self._db.connect() as db:
                    db.execute("INSERT INTO simulation VALUES (1, ?) ON CONFLICT (id) DO UPDATE SET "
                               "state_json = excluded.state_json", (after.model_dump_json(),))
            except Exception as exc:
                log.warning("Execution of %s failed: %s", uid, exc)
                error = self._redact(str(exc))
            self._move(uid, "executing", "failed" if error else "executed", finished_at=now(), error=error,
                       before_json=before.model_dump_json() if before else None,
                       after_json=after.model_dump_json() if after and not error else None)
        self._audit("execution", user, row, status="failed" if error else "executed", error=error,
                    changes=state_changes(before, after) if before and after and not error else [])
        self._close_investigation(row["investigation_id"])
        return self.get(uid)

    def _last_check(self, row: sqlite3.Row) -> None:
        digest = action_hash(row)
        if not hmac.compare_digest(digest, row["approved_hash"] or ""):
            raise Refused("The action changed after its approval")
        seal = self._seal(row, digest, row["decided_by"] or "", row["expires_at"] or "")
        if not hmac.compare_digest(seal, row["approval_seal"] or ""):
            raise Refused("The approval was not given through this application")
        if row["expires_at"] <= now():
            raise Refused("The approval has expired")
        check = self._check(row)
        if not check.valid:
            raise Refused("; ".join(check.reasons))

    def _close_investigation(self, inv_id: str) -> None:
        with self._db.connect() as db:
            db.execute("UPDATE investigations SET status = 'completed' WHERE id = ? AND "
                       "status = 'awaiting_approval' AND NOT EXISTS (SELECT 1 FROM actions WHERE "
                       "investigation_id = ? AND state IN ('proposed', 'approved', 'executing') "
                       "AND json_extract(action_json, '$.type') != 'no_action')",
                       (inv_id, inv_id))

    # ---------- simulated state and views ----------
    @staticmethod
    def _reference(uid: str) -> str:
        return f"TICKET-{uid[:8]}"

    def _state(self, action: ProposedAction) -> SimState:
        with self._db.connect() as db:
            row = db.execute("SELECT state_json FROM simulation").fetchone()
        state = SimState.model_validate_json(row["state_json"]) if row else self._initial.model_copy(deep=True)
        kind, _, name = (action.target_id or "").partition(":")
        if kind == "host":
            state.hosts.setdefault(name, "connected")
        elif kind == "user":
            state.users.setdefault(name, "enabled")
        return state

    def get(self, uid: str) -> dict[str, Any]:
        return self._view(self._row(uid))

    def list(self, state: str | None = None, investigation_id: str | None = None,
             limit: int = 200) -> list[dict[str, Any]]:
        with self._db.connect() as db:
            rows = db.execute(_SELECT + "WHERE (? IS NULL OR a.state = ?) AND "
                              "(? IS NULL OR a.investigation_id = ?) ORDER BY a.created_at DESC LIMIT ?",
                              (state, state, investigation_id, investigation_id, limit)).fetchall()
        return [self._view(r) for r in rows]

    def _view(self, row: sqlite3.Row) -> dict[str, Any]:
        action = ProposedAction.model_validate_json(row["action_json"])
        alert = Alert.model_validate_json(row["alert_json"])
        analysis = (json.loads(row["result_json"]) if row["result_json"] else {}).get("analysis") or {}
        check = self._check(row)
        if row["before_json"] and row["after_json"]:
            before = SimState.model_validate_json(row["before_json"])
            after = SimState.model_validate_json(row["after_json"])
        else:
            before = self._state(action)
            try:
                after = expected_state(action.type.value, action.target_id, self._reference(row["uid"]), before)
            except ValueError:  # invalid proposal: there is nothing to preview
                after = before
        view = {k: row[k] for k in ("uid", "investigation_id", "alert_id", "state", "created_at", "decided_by",
                                    "decided_at", "comment", "expires_at", "executed_by", "finished_at", "error")}
        return view | {
            "alert_title": self._redact(alert.title), "type": action.type.value,
            "target_id": action.target_id, "reason": self._redact(action.reason),
            "action_hash": action_hash(row), "policy_valid": check.valid, "policy_reasons": check.reasons,
            "expired": row["state"] == "approved" and row["expires_at"] <= now(),
            "out_of_scope": bool(analysis.get("out_of_scope")), "is_mock": bool(row["is_mock"]),
            "changes": state_changes(before, after)}
