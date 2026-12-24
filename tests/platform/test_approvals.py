"""Proof that an unapproved, altered, expired or forbidden action cannot reach the sandbox."""
from __future__ import annotations

import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from cybersoc.api.approvals import Refused
from cybersoc.api.auth import User
from cybersoc.sandbox.runner import SandboxError, SandboxUnavailable
from cybersoc.shared.contracts import ActionType, ProposedAction
from cybersoc.shared.mocks import create_guard as create_mock_guard

APPROVER, ANALYST = User(username="approver", role="approver"), User(username="analyst", role="analyst")
OTHER = ProposedAction(id="act:1", type=ActionType.DISABLE_USER, target_id="user:j.carter", reason="x")


@pytest.fixture
def client(harness):
    return harness.client("approver")


def _proposed(harness, client, alert_id="alert:0001") -> dict:
    return harness.investigate(client, alert_id)["actions"][0]


def _approve(client, action, **changes):
    body = {"comment": "Checked", "action_hash": action["action_hash"]} | changes
    return client.post(f"/api/actions/{action['uid']}/approve", json=body)


def _execute(client, action):
    return client.post(f"/api/actions/{action['uid']}/execute")


def _sql(harness, statement: str, *args) -> None:
    with sqlite3.connect(harness.settings.database_path) as db:
        db.execute(statement, args)
    db.close()


def _state(client, action) -> str:
    return client.get(f"/api/actions/{action['uid']}").json()["state"]


def test_approve_and_execute(harness, client):
    action = _proposed(harness, client)
    assert (action["state"], action["policy_valid"]) == ("proposed", True)
    expected = [{"object": "firewall_rules", "name": "198.51.100.42", "before": None, "after": "deny"}]
    assert action["changes"] == expected
    approved = _approve(client, action).json()
    assert (approved["state"], approved["decided_by"], approved["comment"]) == ("approved", "approver", "Checked")
    done = _execute(client, action).json()
    assert (done["state"], done["changes"]) == ("executed", expected)
    assert harness.sandbox.calls == [("block_ip", "ip:198.51.100.42")]
    assert client.get(f"/api/investigations/{action['investigation_id']}").json()["status"] == "completed"
    entries = client.get("/api/audit", params={"investigation_id": action["investigation_id"]}).json()
    kinds = [(e["event_type"], e["payload"].get("decision") or e["payload"].get("status")) for e in entries]
    assert [k for k in kinds if k[0] in ("approval", "execution")] == [
        ("execution", "executed"), ("execution", "started"), ("approval", "approved")]
    assert client.get("/api/audit/verify").json()["valid"]


def test_reject_is_final(harness, client):
    action = _proposed(harness, client)
    answer = client.post(f"/api/actions/{action['uid']}/reject", json={"comment": "No"})
    assert answer.json()["state"] == "rejected"
    assert _approve(client, action).status_code == 409
    assert _execute(client, action).status_code == 409
    assert harness.sandbox.calls == []


def test_unapproved_action_cannot_execute(harness, client):
    action = _proposed(harness, client)
    answer = _execute(client, action)
    assert answer.status_code == 409 and "not approved" in answer.json()["detail"]
    assert harness.sandbox.calls == [] and _state(client, action) == "proposed"


def test_analyst_can_do_nothing(harness, client):
    action = _proposed(harness, client)
    analyst = harness.client("analyst")
    assert _approve(analyst, action).status_code == 403
    assert analyst.post(f"/api/actions/{action['uid']}/reject", json={"comment": "x"}).status_code == 403
    assert _execute(analyst, action).status_code == 403
    # The service checks the role again, without relying on the route.
    for call in (lambda: harness.approvals.approve(action["uid"], ANALYST, "x", action["action_hash"]),
                 lambda: harness.approvals.reject(action["uid"], ANALYST, "x"),
                 lambda: harness.approvals.execute(action["uid"], ANALYST)):
        with pytest.raises(Refused):
            call()
    assert _state(client, action) == "proposed" and harness.sandbox.calls == []


def test_comment_and_displayed_hash_are_required(harness, client):
    action = _proposed(harness, client)
    assert _approve(client, action, comment="   ").status_code == 409
    assert _approve(client, action, action_hash="0" * 64).status_code == 409
    assert _approve(client, action, action_hash="x").status_code == 422
    assert _state(client, action) == "proposed"


def test_action_altered_before_approval(harness, client):
    action = _proposed(harness, client)
    _sql(harness, "UPDATE actions SET action_json = ?", OTHER.model_dump_json())
    assert _approve(client, action).status_code == 409  # hash of what was displayed
    altered = client.get(f"/api/actions/{action['uid']}").json()
    answer = _approve(client, altered)  # even with the new hash
    assert answer.status_code == 409 and "not the one proposed" in answer.json()["detail"]


def test_action_altered_after_approval(harness, client):
    action = _proposed(harness, client)
    _approve(client, action)
    _sql(harness, "UPDATE actions SET action_json = ?", OTHER.model_dump_json())
    done = _execute(client, action).json()
    assert done["state"] == "failed" and "changed after its approval" in done["error"]
    assert harness.sandbox.calls == []


def test_approval_forged_in_the_database(harness, client):
    action = _proposed(harness, client)
    _sql(harness, "UPDATE actions SET state = 'approved', decided_by = 'approver', approved_hash = ?, "
                  "expires_at = '2999-01-01', approval_seal = 'forged'", action["action_hash"])
    done = _execute(client, action).json()
    assert done["state"] == "failed" and "not given through this application" in done["error"]
    assert harness.sandbox.calls == []


def test_expired_approval(make_harness):
    harness = make_harness(approval_minutes=0.0005)  # 30 ms
    client = harness.client("approver")
    action = _proposed(harness, client)
    _approve(client, action)
    time.sleep(0.1)
    answer = _execute(client, action)
    assert answer.status_code == 409 and "expired" in answer.json()["detail"]
    assert client.get(f"/api/actions/{action['uid']}").json()["expired"] is True
    assert harness.sandbox.calls == []


def test_extending_the_expiry_in_the_database_breaks_the_seal(harness, client):
    action = _proposed(harness, client)
    _approve(client, action)
    _sql(harness, "UPDATE actions SET expires_at = '2999-01-01'")
    assert _execute(client, action).json()["state"] == "failed"
    assert harness.sandbox.calls == []


def test_no_double_execution(harness, client):
    action = _proposed(harness, client)
    _approve(client, action)
    harness.sandbox.delay = 0.2

    def attempt(_):
        try:
            return harness.approvals.execute(action["uid"], APPROVER)["state"]
        except Refused:
            return "refused"

    with ThreadPoolExecutor(5) as pool:
        results = list(pool.map(attempt, range(5)))
    assert sorted(results) == ["executed"] + ["refused"] * 4
    assert len(harness.sandbox.calls) == 1
    assert _execute(client, action).status_code == 409


def test_only_one_of_two_simultaneous_decisions_wins(harness, client):
    action = _proposed(harness, client)

    def decide(n):
        try:
            if n % 2:
                return harness.approvals.reject(action["uid"], APPROVER, "no")["state"]
            return harness.approvals.approve(action["uid"], APPROVER, "yes", action["action_hash"])["state"]
        except Refused:
            return "refused"

    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(decide, range(6)))
    assert results.count("refused") == 5


@pytest.mark.parametrize("alert_id,reason", [
    ("alert:0004", "needs a target of type host"),  # the mock engine wants to isolate a user
    ("alert:0008", "protected host"),               # the authorised scanner
])
def test_forbidden_action_cannot_be_approved(harness, client, alert_id, reason):
    action = _proposed(harness, client, alert_id)
    assert not action["policy_valid"]
    answer = _approve(client, action)
    assert answer.status_code == 409 and reason in answer.json()["detail"]


def test_policy_is_checked_again_just_before_execution(harness, client):
    action = _proposed(harness, client)
    _approve(client, action)
    harness.approvals._policy.protected_networks.append("198.51.100.0/24")
    done = _execute(client, action).json()
    assert done["state"] == "failed" and "protected network" in done["error"]
    assert harness.sandbox.calls == []


def test_mock_guard_does_not_open_the_policy(harness, client):
    harness.runtime.guard = create_mock_guard(None)
    action = _proposed(harness, client, "alert:0008")
    assert _approve(client, action).status_code == 409


def test_containment_is_impossible_when_out_of_scope(harness, client):
    """Even if an engine wrongly proposes a valid containment action for an out-of-scope analysis."""
    action = _proposed(harness, client)
    with sqlite3.connect(harness.settings.database_path) as db:
        result = json.loads(db.execute("SELECT result_json FROM investigations").fetchone()[0])
        result["analysis"]["out_of_scope"] = True
        db.execute("UPDATE investigations SET result_json = ?", (json.dumps(result),))
    db.close()
    answer = _approve(client, action)
    assert answer.status_code == 409 and "out of scope" in answer.json()["detail"]


def test_ticket_is_possible_when_out_of_scope(harness, client):
    action = _proposed(harness, client, "alert:0011")
    assert (action["type"], action["out_of_scope"]) == ("create_ticket", True)
    _approve(client, action)
    assert _execute(client, action).json()["changes"][0]["object"] == "tickets"


def test_without_docker_nothing_runs_and_the_approval_stays(harness, client):
    action = _proposed(harness, client)
    _approve(client, action)
    harness.sandbox.unavailable = SandboxUnavailable("Docker is not available, so the action was not executed.")
    answer = _execute(client, action)
    assert answer.status_code == 503 and "Docker" in answer.json()["detail"]
    assert _state(client, action) == "approved" and harness.sandbox.calls == []


def test_sandbox_failure_changes_nothing(harness, client):
    action = _proposed(harness, client)
    _approve(client, action)
    harness.sandbox.failure = SandboxError("timeout")
    done = _execute(client, action).json()
    assert (done["state"], done["error"]) == ("failed", "timeout")
    assert _execute(client, action).status_code == 409  # failed is final
    again = _proposed(harness, client)
    assert again["changes"][0]["before"] is None


def test_no_execution_and_no_approval_without_audit(harness, client, monkeypatch):
    first = _proposed(harness, client)
    _approve(client, first)
    second = _proposed(harness, client, "alert:0002")

    def broken(event):
        raise OSError("disk full")

    monkeypatch.setattr(harness.runtime.audit, "append", broken)
    with pytest.raises(OSError):
        harness.approvals.approve(second["uid"], APPROVER, "ok", second["action_hash"])
    with pytest.raises(OSError):
        harness.approvals.execute(first["uid"], APPROVER)
    assert harness.approvals.get(second["uid"])["state"] == "proposed"
    assert harness.approvals.get(first["uid"])["state"] == "failed"
    assert harness.sandbox.calls == []


def test_restart_cancels_approvals_and_running_work(harness, client):
    action = _proposed(harness, client)
    _approve(client, action)
    harness.approvals.recover()
    assert _execute(client, action).status_code == 409
    _sql(harness, "UPDATE actions SET state = 'executing'")
    harness.approvals.recover()
    assert _state(client, action) == "failed"
