from __future__ import annotations

import json
import sqlite3
import threading
import time

import pytest
from fastapi.testclient import TestClient

from cybersoc.api.app import create_app
from cybersoc.api.config import PlatformSettings
from cybersoc.api.create_users import create_demo_users
from cybersoc.shared.factory import Settings

from .conftest import PASSWORDS, SAMPLES, FakeSandbox


@pytest.fixture
def analyst(harness):
    return harness.client("analyst")


def test_everything_except_health_and_login_needs_a_session(harness):
    client = harness.client()
    assert client.get("/api/health").json() == {"status": "ok"}
    checked = 0
    for path, methods in harness.app.openapi()["paths"].items():
        for method in methods:
            if path in ("/api/health", "/api/login", "/api/logout"):
                continue
            url = path.replace("{", "").replace("}", "")
            assert client.request(method, url).status_code == 401, (method, path)
            checked += 1
    assert checked >= 15


def test_login_logout_and_hashes(harness):
    client = harness.client("analyst")
    cookie = client.cookies.get("cybersoc_session")
    assert client.get("/api/me").json() == {"username": "analyst", "role": "analyst"}
    with sqlite3.connect(harness.settings.database_path) as db:
        stored = str(db.execute("SELECT * FROM users").fetchall() + db.execute("SELECT * FROM sessions").fetchall())
    db.close()
    assert "argon2id" in stored and cookie not in stored
    assert not any(p in stored for p in PASSWORDS.values())
    client.post("/api/logout")
    assert client.get("/api/me", headers={"Cookie": f"cybersoc_session={cookie}"}).status_code == 401


def test_cookie_flags_and_headers(harness):
    answer = harness.client().post("/api/login", json={"username": "analyst", "password": PASSWORDS["analyst"]})
    cookie = answer.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert "default-src 'self'" in answer.headers["content-security-policy"]


def test_session_expires_on_the_server(harness, analyst):
    assert analyst.get("/api/me").status_code == 200
    with sqlite3.connect(harness.settings.database_path) as db:
        db.execute("UPDATE sessions SET expires_at = '2020-01-01T00:00:00+00:00'")
    db.close()
    assert analyst.get("/api/me").status_code == 401


def test_wrong_passwords_are_limited(harness):
    client = harness.client()
    codes = [client.post("/api/login", json={"username": "analyst", "password": "no"}).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_other_origins_and_hosts_are_refused(harness, analyst):
    body = {"alert_id": "alert:0001"}
    refused = analyst.post("/api/investigations", json=body, headers={"Origin": "http://localhost:4040"})
    assert refused.status_code == 403
    assert analyst.get("/api/me", headers={"Host": "evil.example"}).status_code == 400
    answer = analyst.get("/api/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in answer.headers
    ok = analyst.post("/api/investigations", json=body, headers={"Origin": "http://127.0.0.1:8000"})
    assert ok.status_code == 202


def test_alerts_filters(harness, analyst):
    def ids(**params):
        return [a["id"] for a in analyst.get("/api/alerts", params=params).json()["items"]]
    assert len(ids()) == 11 and "EDR-Beta" in analyst.get("/api/alerts").json()["sources"]
    assert ids(q="eternalblue") == ["alert:0002"]
    assert len(ids(source="EDR-Beta")) == 2
    harness.investigate(analyst, "alert:0001")
    assert len(ids(status="new")) == 10 and ids(status="awaiting_approval") == ["alert:0001"]
    assert analyst.get("/api/alerts/alert:9999").status_code == 404


def test_labels_never_reach_the_interface(analyst):
    assert "out_of_scope" not in analyst.get("/api/alerts/alert:0011").text


def test_investigation_result_and_history(harness, analyst):
    view = harness.investigate(analyst, "alert:0001")
    assert view["status"] == "awaiting_approval" and view["is_mock"]
    assert view["outcome"] == {"kind": "verdict", "verdict": "true_positive", "severity": "high"}
    assert {s["agent"] for s in view["steps"]} >= {"triage", "rag", "investigation", "response"}
    assert view["sources"]["evt:0001-1"]["kind"] == "event"
    assert view["sources"]["playbook:brute_force"]["kind"] == "playbook"
    assert len(analyst.get("/api/alerts/alert:0001").json()["history"]) == 1


def test_out_of_scope_hides_the_placeholder(harness, analyst):
    view = harness.investigate(analyst, "alert:0011")
    assert view["outcome"] == {"kind": "out_of_scope"}
    assert set(view["analysis"]) == {"out_of_scope", "summary"} and view["risk"] is None
    assert "benign" not in json.dumps({k: view[k] for k in ("analysis", "outcome", "steps", "risk")})
    assert view["actions"][0]["type"] == "create_ticket"


def test_unknown_citation_is_marked(harness, analyst):
    view = harness.investigate(analyst, "alert:0002")  # the mock always cites evt:0001-1
    assert view["sources"]["evt:0001-1"]["known"] is False


def test_live_progress(harness, analyst):
    inv_id = analyst.post("/api/investigations", json={"alert_id": "alert:0003"}).json()["id"]
    text = analyst.get(f"/api/investigations/{inv_id}/events").text
    assert text.count("event: step") == 6 and text.rstrip().endswith("event: done\ndata: {}")
    ids = [int(line[4:]) for line in text.splitlines() if line.startswith("id: ")]
    rest = analyst.get(f"/api/investigations/{inv_id}/events", headers={"Last-Event-ID": str(ids[3])}).text
    assert rest.count("event: step") == 2


def test_slow_engine_does_not_block_and_runs_one_at_a_time(harness, analyst, monkeypatch):
    release, running, peak = threading.Event(), [], []
    original = harness.runtime.engine.investigate

    def slow(alert, config, *, on_step=None):
        running.append(alert.id)
        peak.append(len(running))
        release.wait(10)
        try:
            return original(alert, config, on_step=on_step)
        finally:
            running.remove(alert.id)

    monkeypatch.setattr(harness.runtime.engine, "investigate", slow)
    ids = [analyst.post("/api/investigations", json={"alert_id": a}).json()["id"] for a in ("alert:0001", "alert:0002")]
    time.sleep(0.1)
    assert analyst.get("/api/alerts").status_code == 200
    assert analyst.post("/api/investigations", json={"alert_id": "alert:0001"}).status_code == 409
    release.set()
    assert all(harness.wait(analyst, i)["status"] == "awaiting_approval" for i in ids)
    assert max(peak) == 1


@pytest.mark.parametrize("behaviour", ["raises", "invalid", "other_alert", "reports_failure"])
def test_bad_engine_results_become_failures(harness, analyst, monkeypatch, behaviour, sample_alerts):
    original = harness.runtime.engine.investigate

    def engine(alert, config, *, on_step=None):
        if behaviour == "raises":
            raise RuntimeError("boom password=hunter2222")
        if behaviour == "other_alert":
            return original(sample_alerts["alert:0002"], config)
        inv = original(alert, config)
        if behaviour == "invalid":
            return inv.model_copy(update={"analysis": {"verdict": "certainly"}})
        return inv.model_copy(update={"status": "failed", "error": "model unavailable"})

    monkeypatch.setattr(harness.runtime.engine, "investigate", engine)
    view = harness.investigate(analyst, "alert:0001")
    assert view["status"] == "failed" and view["error"] and view["actions"] == []
    assert "hunter2222" not in json.dumps(view)


def test_restart_marks_interrupted_investigations_as_failed(harness, analyst):
    view = harness.investigate(analyst, "alert:0001")
    for status in ("queued", "running"):
        with sqlite3.connect(harness.settings.database_path) as db:
            db.execute("UPDATE investigations SET status = ?", (status,))
        db.close()
        harness.app.state.investigations.recover()
        after = analyst.get(f"/api/investigations/{view['id']}").json()
        assert after["status"] == "failed" and "restart" in after["error"]


def test_config_is_validated(analyst):
    def start(**config):
        return analyst.post("/api/investigations", json={"alert_id": "alert:0001", "config": config}).status_code
    assert start(top_k=500) == 422
    assert start(unknown=1) == 422
    assert start(agent_mode="single", retrieval_mode="none") == 202


def test_graph(harness, analyst):
    assert analyst.get("/api/graph/neighbors", params={"node_id": "host:WS-014"}).json()["nodes"] == []
    for _ in range(2):
        harness.investigate(analyst, "alert:0002")
    graph = analyst.get("/api/graph/neighbors", params={"node_id": "host:WS-014"}).json()
    assert {n["id"] for n in graph["nodes"]} == {"host:WS-014", "alert:0002"} and len(graph["edges"]) == 1
    assert analyst.get("/api/graph/neighbors", params={"node_id": "x", "depth": 9}).status_code == 422


def test_system_metrics_and_experiments(harness, analyst):
    harness.investigate(analyst, "alert:0011")
    system = analyst.get("/api/system").json()
    assert "engine" in system["mock_backends"] and "guard" not in system["mock_backends"]
    metrics = analyst.get("/api/metrics").json()
    assert metrics["alerts"] == 11 and metrics["out_of_scope"] == 1 and metrics["actions"] == {"proposed": 1}
    data = analyst.get("/api/experiments").json()
    assert all(r["is_sample"] for r in data["main"]["results"]) and len(data["main"]["results"]) == 4
    assert data["security"]["error"] and data["security"]["results"] == []


def test_dashboard_files_cannot_escape(harness, tmp_path):
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("<html>app</html>")
    client = harness.client()
    assert "app" in client.get("/incidents/alert:0001").text
    assert client.get("/api/nothing").status_code == 404
    for path in ("/..%2ftest.db", "/%2e%2e/test.db"):
        assert "SQLite" not in client.get(path).text


def test_application_with_all_mocks(tmp_path):
    app = create_app(Settings(_env_file=None, database_path=str(tmp_path / "m.db"),
                              alerts_path=str(SAMPLES / "alerts.jsonl")),
                     PlatformSettings(_env_file=None), sandbox=FakeSandbox())
    app.state.auth.set_user("analyst", "a-test-pw", "analyst")
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        client.post("/api/login", json={"username": "analyst", "password": "a-test-pw"})
        assert client.get("/api/audit").json()[0]["event_type"] == "login"
        assert client.get("/api/audit/verify").json()["valid"] is None


def test_demo_accounts_are_random(tmp_path):
    path = str(tmp_path / "u.db")
    first, second = create_demo_users(path), create_demo_users(path)
    assert set(first) == {"analyst", "approver"} and first != second
    assert min(len(p) for p in first.values()) >= 16
