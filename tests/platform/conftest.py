from __future__ import annotations

import time
from pathlib import Path

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

from cybersoc.api.app import create_app
from cybersoc.api.config import PlatformSettings
from cybersoc.sandbox.runner import SimState, expected_state
from cybersoc.shared.contracts import Alert
from cybersoc.shared.factory import Settings, build_runtime

ROOT = Path(__file__).parents[2]
SAMPLES = ROOT / "data" / "samples"
PASSWORDS = {"analyst": "analyst-pw-for-tests", "approver": "approver-pw-for-tests"}


class FakeSandbox:
    """Stands in for Docker in tests only. The application itself has no such fallback."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []
        self.unavailable: Exception | None = None
        self.failure: Exception | None = None
        self.delay = 0.0

    def check(self) -> None:
        if self.unavailable:
            raise self.unavailable

    def run(self, action_type, target_id, reference, state: SimState) -> SimState:
        self.calls.append((action_type, target_id))
        time.sleep(self.delay)
        if self.failure:
            raise self.failure
        return expected_state(action_type, target_id, reference, state)


class Harness:
    """The application with real guard and audit log, mock engine, and one client per account."""

    def __init__(self, tmp_path: Path, **platform: object) -> None:
        self.settings = Settings(_env_file=None, database_path=str(tmp_path / "test.db"),
                                 alerts_path=str(SAMPLES / "alerts.jsonl"),
                                 results_path=str(SAMPLES / "results_summary.json"),
                                 guard_backend="real", audit_backend="real")
        self.platform = PlatformSettings(_env_file=None, frontend_dist=str(tmp_path / "dist"),
                                         security_results_path=str(tmp_path / "none.json"), **platform)
        self.runtime = build_runtime(self.settings)
        self.sandbox = FakeSandbox()
        self.app = create_app(platform=self.platform, runtime=self.runtime, sandbox=self.sandbox)
        # Cheap hashes: the tests do not measure the strength of argon2.
        self.app.state.auth._hasher = PasswordHasher(time_cost=1, memory_cost=64, parallelism=1)
        for name, password in PASSWORDS.items():
            self.app.state.auth.set_user(name, password, name)
        self.approvals = self.app.state.approvals

    def client(self, account: str | None = None) -> TestClient:
        client = TestClient(self.app, base_url="http://127.0.0.1:8000")
        if account:
            answer = client.post("/api/login", json={"username": account, "password": PASSWORDS[account]})
            assert answer.status_code == 200, answer.text
        return client

    def investigate(self, client: TestClient, alert_id: str) -> dict:
        answer = client.post("/api/investigations", json={"alert_id": alert_id})
        assert answer.status_code == 202, answer.text
        return self.wait(client, answer.json()["id"])

    @staticmethod
    def wait(client: TestClient, inv_id: str) -> dict:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            view = client.get(f"/api/investigations/{inv_id}").json()
            if view["status"] not in ("queued", "running"):
                return view
            time.sleep(0.02)
        raise AssertionError("The investigation did not finish")


@pytest.fixture
def make_harness(tmp_path):
    started = []

    def make(**platform) -> Harness:
        harness = Harness(tmp_path, **platform)
        lifespan = TestClient(harness.app, base_url="http://127.0.0.1:8000")
        lifespan.__enter__()
        started.append(lifespan)
        return harness

    yield make
    for client in started:
        client.__exit__(None, None, None)


@pytest.fixture
def harness(make_harness) -> Harness:
    return make_harness()


@pytest.fixture(scope="session")
def sample_alerts() -> dict[str, Alert]:
    lines = (SAMPLES / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    return {a.id: a for a in (Alert.model_validate_json(x) for x in lines if x.strip())}
