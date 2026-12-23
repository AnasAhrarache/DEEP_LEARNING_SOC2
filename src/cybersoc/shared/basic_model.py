"""Minimal OpenAI-compatible client for Ollama. Lets Persons 2 and 3 use a real model."""
from __future__ import annotations

import re
import time
from typing import Any

import httpx

from .contracts import Message, ModelResponse
from .factory import Settings

_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL)
_TIMEOUT = httpx.Timeout(120.0, connect=5.0)
_MAX_RETRIES = 3


def _strip_think(text: str) -> str:
    return _THINK_RE.sub("", text).strip()


def _full_name(model: str) -> str:
    """Ollama lists a model without a tag as "<name>:latest". A registry port ("host:5000/name") is not a tag."""
    return model if ":" in model.rsplit("/", 1)[-1] else f"{model}:latest"


def check_server(settings: Settings) -> tuple[bool, str]:
    """Return (ok, message). Prints the fix command when something is wrong."""
    base = settings.model_base_url.rstrip("/")
    try:
        r = httpx.get(f"{base.replace('/v1', '')}/api/tags", timeout=5.0)
        r.raise_for_status()
        models = [m["name"] for m in r.json().get("models", [])]
    except Exception as exc:
        return False, (
            f"Ollama not reachable at {base}: {exc}\n"
            "Fix: install from https://ollama.com and run: ollama serve"
        )
    if _full_name(settings.model_name) not in {_full_name(m) for m in models}:
        return False, (
            f"Model '{settings.model_name}' not found. Available: {models}\n"
            f"Fix: python scripts/shared/setup_ollama.py"
        )
    return True, f"Server OK. Model '{settings.model_name}' is available."


class _BasicModelClient:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client = httpx.Client(timeout=_TIMEOUT)

    def generate(
        self,
        messages: list[Message],
        *,
        json_schema: dict[str, Any] | None = None,
        max_tokens: int = 512,
        temperature: float = 0,
        seed: int = 42,
    ) -> ModelResponse:
        payload: dict[str, Any] = {
            "model": self._settings.model_name,
            "messages": [m.model_dump() for m in messages],
            "max_tokens": max_tokens,
            "temperature": temperature,
            "seed": seed,
            "stream": False,
            "options": {"reasoning_effort": "none"},
        }
        if json_schema:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "response", "schema": json_schema, "strict": True},
            }

        url = self._settings.model_base_url.rstrip("/") + "/chat/completions"
        last_exc: Exception | None = None

        for attempt in range(_MAX_RETRIES):
            try:
                t0 = time.perf_counter()
                resp = self._client.post(url, json=payload)
                latency = (time.perf_counter() - t0) * 1000

                if resp.status_code == 400 and attempt == 0 and "reasoning_effort" in str(resp.text):
                    # Server does not support reasoning_effort — retry without it
                    payload.pop("options", None)
                    continue

                resp.raise_for_status()
                data = resp.json()
                choice = data["choices"][0]
                raw_text = choice["message"]["content"] or ""
                text = _strip_think(raw_text)

                usage = data.get("usage", {})
                return ModelResponse(
                    text=text,
                    model=self._settings.model_name,
                    prompt_tokens=usage.get("prompt_tokens", 0),
                    completion_tokens=usage.get("completion_tokens", 0),
                    latency_ms=latency,
                )
            except (httpx.HTTPError, KeyError, ValueError) as exc:
                last_exc = exc
                if attempt < _MAX_RETRIES - 1:
                    time.sleep(2 ** attempt)

        raise RuntimeError(f"Model request failed after {_MAX_RETRIES} attempts: {last_exc}")


def create_model_client(settings: Settings) -> _BasicModelClient:
    return _BasicModelClient(settings)
