"""Run a simulated action in a locked-down container. There is no fallback on the host."""
from __future__ import annotations

import json
import subprocess
import uuid
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .executor import apply_action

IMAGE = "cybersoc-sandbox:1"


class SimState(BaseModel):
    """The simulated environment. No key here is linked to a real machine or account."""
    model_config = ConfigDict(extra="forbid")

    hosts: dict[str, Literal["connected", "isolated"]] = Field(default_factory=dict)
    users: dict[str, Literal["enabled", "disabled"]] = Field(default_factory=dict)
    firewall_rules: dict[str, Literal["allow", "deny"]] = Field(default_factory=dict)
    tickets: dict[str, Literal["open"]] = Field(default_factory=dict)


class SandboxUnavailable(RuntimeError):
    """Nothing was executed because the isolated environment cannot be used."""


class SandboxError(RuntimeError):
    """The container was started but did not give a valid result."""


class Sandbox(Protocol):
    def check(self) -> None: ...
    def run(self, action_type: str, target_id: str | None, reference: str, state: SimState) -> SimState: ...


def expected_state(action_type: str, target_id: str | None, reference: str, state: SimState) -> SimState:
    return SimState.model_validate(apply_action(state.model_dump(), action_type, target_id, reference))


def state_changes(before: SimState, after: SimState) -> list[dict[str, Any]]:
    changes = []
    for section, new in after.model_dump().items():
        old = getattr(before, section)
        for name in sorted({*old, *new}):
            if old.get(name) != new.get(name):
                changes.append({"object": section, "name": name,
                                "before": old.get(name), "after": new.get(name)})
    return changes


def docker_command(name: str, image: str = IMAGE) -> list[str]:
    """Constant arguments only: the action travels as JSON on standard input, never in the command."""
    return ["docker", "run", "--rm", "--interactive", "--name", name, "--label", "cybersoc.sandbox=1",
            "--pull", "never", "--network", "none", "--read-only", "--user", "65534:65534",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "64m",
            "--memory-swap", "64m", "--cpus", "0.5", "--pids-limit", "32", "--ipc", "none", image]


class DockerSandbox:
    def __init__(self, image: str = IMAGE, timeout_s: float = 30) -> None:
        self._image = image
        self._timeout = timeout_s

    def check(self) -> None:
        try:
            result = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", self._image],
                                    capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SandboxUnavailable("Docker is not available, so the action was not executed. "
                                     "Start Docker Desktop and try again.") from exc
        if result.returncode == 0:
            return
        if "no such image" in result.stderr.lower():
            raise SandboxUnavailable("The sandbox image is missing, so the action was not executed. "
                                     "Run scripts/platform/setup.ps1.")
        raise SandboxUnavailable("Docker is not running, so the action was not executed. "
                                 "Start Docker Desktop and try again.")

    def run(self, action_type: str, target_id: str | None, reference: str, state: SimState) -> SimState:
        name = f"cybersoc-sandbox-{uuid.uuid4().hex[:12]}"
        request = json.dumps({"action_type": action_type, "target_id": target_id,
                              "reference": reference, "state": state.model_dump()})
        try:
            result = subprocess.run(docker_command(name, self._image), input=request, capture_output=True,
                                    text=True, encoding="utf-8", timeout=self._timeout)
        except subprocess.TimeoutExpired as exc:
            subprocess.run(["docker", "rm", "--force", name], capture_output=True, timeout=15)
            raise SandboxError(f"The sandbox did not finish within {self._timeout:g} seconds") from exc
        except OSError as exc:
            raise SandboxUnavailable("Docker is not available, so the action was not executed.") from exc
        try:
            answer = json.loads(result.stdout)
            if result.returncode != 0 or not answer.get("ok"):
                raise SandboxError(f"The sandbox refused the action: {answer.get('error', 'unknown error')}")
            before = SimState.model_validate(answer["before"])
            after = SimState.model_validate(answer["after"])
        except (ValueError, KeyError, AttributeError, ValidationError) as exc:
            detail = result.stderr.strip()[-300:] or "invalid output"
            raise SandboxError(f"The sandbox did not return a valid result: {detail}") from exc
        # The container is not trusted either: only the approved change is accepted.
        if before != state or after != expected_state(action_type, target_id, reference, state):
            raise SandboxError("The sandbox returned an unexpected change, so it was discarded")
        return after
