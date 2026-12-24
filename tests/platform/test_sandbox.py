from __future__ import annotations

import json
import subprocess
import uuid

import pytest

from cybersoc.sandbox import runner
from cybersoc.sandbox.runner import (
    IMAGE,
    DockerSandbox,
    SandboxError,
    SandboxUnavailable,
    SimState,
    docker_command,
    expected_state,
    state_changes,
)

STATE = SimState(hosts={"WS-014": "connected"}, users={"j.carter": "enabled"})


def test_expected_changes():
    after = expected_state("isolate_host", "host:WS-014", "T", STATE)
    assert state_changes(STATE, after) == [
        {"object": "hosts", "name": "WS-014", "before": "connected", "after": "isolated"}]
    assert STATE.hosts["WS-014"] == "connected"
    assert expected_state("no_action", None, "T", STATE) == STATE
    with pytest.raises(ValueError):
        expected_state("block_ip", "host:WS-014", "T", STATE)
    with pytest.raises(ValueError):
        expected_state("format_disk", None, "T", STATE)


def test_command_is_constant_and_locked_down():
    text = " ".join(docker_command("n"))
    for option in ("--network none", "--read-only", "--user 65534:65534", "--cap-drop ALL", "--memory 64m",
                   "--security-opt no-new-privileges", "--pids-limit 32", "--pull never"):
        assert option in text
    assert "docker.sock" not in text and "--volume" not in text and "--privileged" not in text


def test_model_text_never_reaches_the_command(monkeypatch):
    seen = {}

    def fake_run(command, **options):
        seen.update(command=command, options=options)
        before = json.loads(options["input"])["state"]
        after = json.loads(options["input"])["state"]
        after["hosts"]["$(reboot)"] = "isolated"
        return subprocess.CompletedProcess(command, 0, json.dumps({"ok": True, "before": before, "after": after}), "")

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    DockerSandbox().run("isolate_host", "host:$(reboot)", "T", STATE)
    assert not any("reboot" in part for part in seen["command"])
    assert not seen["options"].get("shell")


@pytest.mark.parametrize("output,code", [
    ("", 1), ("not json", 0), ('{"ok": false, "error": "x"}', 1), ("[]", 0),
    (json.dumps({"ok": True, "before": STATE.model_dump(), "after": STATE.model_dump()}), 0),  # change missing
    (json.dumps({"ok": True, "before": STATE.model_dump(), "after": {"hosts": {"WS-014": "exploded"}}}), 0),
], ids=["empty", "text", "refused", "list", "no-change", "bad-state"])
def test_unexpected_container_output_is_refused(monkeypatch, output, code):
    monkeypatch.setattr(runner.subprocess, "run",
                        lambda command, **_: subprocess.CompletedProcess(command, code, output, ""))
    with pytest.raises(SandboxError):
        DockerSandbox().run("isolate_host", "host:WS-014", "T", STATE)


@pytest.mark.parametrize("error,message", [
    (None, "Docker is not available"), ("Error: No such image: x", "image is missing"),
    ("Cannot connect to the Docker daemon", "Docker is not running")])
def test_without_docker_execution_is_refused(monkeypatch, error, message):
    def fake_run(command, **_):
        if error is None:
            raise FileNotFoundError("docker")
        return subprocess.CompletedProcess(command, 1, "", error)

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    with pytest.raises(SandboxUnavailable, match=message):
        DockerSandbox().check()


# ---------- With Docker ----------

def _inside(code: str) -> subprocess.CompletedProcess:
    """Run a probe with exactly the options of the application, but another program."""
    command = docker_command(f"cybersoc-sandbox-probe-{uuid.uuid4().hex[:8]}")
    command = [*command[:-1], "--entrypoint", "python", IMAGE, "-I", "-c", code]
    return subprocess.run(command, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)


@pytest.mark.docker
def test_docker_executes_only_the_simulated_change():
    sandbox = DockerSandbox()
    sandbox.check()
    after = sandbox.run("disable_user", "user:j.carter", "T", STATE)
    assert after == expected_state("disable_user", "user:j.carter", "T", STATE)


@pytest.mark.docker
def test_docker_isolation():
    probe = """
import json, os, socket
def attempt(f):
    try:
        f(); return "possible"
    except OSError:
        return "blocked"
status = dict(l.split(":\\t", 1) for l in open("/proc/self/status").read().splitlines() if ":\\t" in l)
print(json.dumps({
  "uid": os.getuid(),
  "write_root": attempt(lambda: open("/x", "w")), "write_tmp": attempt(lambda: open("/tmp/x", "w")),
  "write_app": attempt(lambda: open("/app/executor.py", "a")),
  "internet": attempt(lambda: socket.create_connection(("1.1.1.1", 53), 2)),
  "host": attempt(lambda: socket.create_connection(("172.17.0.1", 80), 2)),
  "dns": attempt(lambda: socket.gethostbyname("example.com")),
  "interfaces": [n for _, n in socket.if_nameindex()],
  "docker_socket": os.path.exists("/var/run/docker.sock"),
  "capabilities": int(status["CapEff"].strip(), 16) | int(status["CapBnd"].strip(), 16),
  "no_new_privileges": status["NoNewPrivs"].strip(),
  "memory": open("/sys/fs/cgroup/memory.max").read().strip(),
  "pids": open("/sys/fs/cgroup/pids.max").read().strip(),
}))"""
    result = _inside(probe)
    assert result.returncode == 0, result.stderr
    seen = json.loads(result.stdout)
    interfaces = seen.pop("interfaces")
    # Unused tunnel devices of the kernel may be listed, but there is no real interface.
    assert "lo" in interfaces and not any(n.startswith(("eth", "en")) for n in interfaces)
    assert seen == {"uid": 65534, "write_root": "blocked", "write_tmp": "blocked", "write_app": "blocked",
                    "internet": "blocked", "host": "blocked", "dns": "blocked", "docker_socket": False,
                    "capabilities": 0, "no_new_privileges": "1", "memory": str(64 * 1024 * 1024), "pids": "32"}


@pytest.mark.docker
def test_docker_memory_limit():
    result = _inside("print('started', flush=True); x = bytearray(300 * 1024 * 1024); print('allocated')")
    assert "started" in result.stdout and "allocated" not in result.stdout


@pytest.mark.docker
def test_docker_timeout_removes_the_container(monkeypatch):
    names = []

    def slow_command(name, image):
        names.append(name)
        command = docker_command(name, image)
        return [*command[:-1], "--entrypoint", "python", image, "-c", "import time; time.sleep(60)"]

    monkeypatch.setattr(runner, "docker_command", slow_command)
    with pytest.raises(SandboxError, match="did not finish"):
        DockerSandbox(timeout_s=4).run("no_action", None, "T", STATE)
    left = subprocess.run(["docker", "ps", "-aq", "--filter", f"name={names[0]}"], capture_output=True, text=True)
    assert left.returncode == 0 and left.stdout == ""


@pytest.mark.docker
def test_docker_missing_image():
    with pytest.raises(SandboxUnavailable, match="image is missing"):
        DockerSandbox(image="cybersoc-sandbox:does-not-exist").check()


@pytest.mark.docker
def test_approved_action_in_the_real_sandbox(harness):
    harness.approvals._sandbox = DockerSandbox()
    client = harness.client("approver")
    action = harness.investigate(client, "alert:0001")["actions"][0]
    client.post(f"/api/actions/{action['uid']}/approve", json={"comment": "ok", "action_hash": action["action_hash"]})
    done = client.post(f"/api/actions/{action['uid']}/execute").json()
    assert done["state"] == "executed", done["error"]
    assert done["changes"] == [
        {"object": "firewall_rules", "name": "198.51.100.42", "before": None, "after": "deny"}]
