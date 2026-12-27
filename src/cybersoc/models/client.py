"""Client for any OpenAI-compatible server (vLLM, Ollama, llama.cpp or our Transformers server). No PyTorch here."""
from __future__ import annotations

import json
import re
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import httpx
from jsonschema import Draft202012Validator

from cybersoc.shared.contracts import Message, ModelResponse
from cybersoc.shared.factory import Settings

_THINK = re.compile(r"<think>.*?(?:</think>|\Z)", re.DOTALL)
_FENCE = re.compile(r"\A```(?:json)?\s*(.*?)\s*```\Z", re.DOTALL)
# How each server is told not to think. A server that refuses these fields gets the request again without them.
_NO_THINKING = {"reasoning_effort": "none", "chat_template_kwargs": {"enable_thinking": False}}
_MAX_ERRORS_SHOWN = 3


class ModelError(RuntimeError):
    """The server did not give a usable answer: unreachable, too slow, or an error status."""


class RequestRefused(ModelError):
    """The server refused the request itself, for example because the prompt does not fit in its context."""


@dataclass
class _Answer:
    text: str
    prompt_tokens: int
    completion_tokens: int
    ttft_ms: float | None
    latency_ms: float
    finish_reason: str | None


def clean_text(text: str) -> str:
    """Remove thinking blocks, even one that was cut before its end, and a Markdown fence around the whole answer."""
    text = _THINK.sub("", text)
    if "</think>" in text:  # some templates open the block in the prompt, so only its end is in the answer
        text = text.rsplit("</think>", 1)[1]
    text = text.strip()
    fence = _FENCE.match(text)
    return fence.group(1) if fence else text


def schema_errors(text: str, schema: dict[str, Any]) -> list[str]:
    """Return what is wrong with the answer, or an empty list when it respects the schema."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        return [f"not valid JSON: {exc}"]
    found = sorted(Draft202012Validator(schema).iter_errors(data), key=lambda e: list(map(str, e.absolute_path)))
    return [f"{'/'.join(map(str, e.absolute_path)) or 'answer'}: {e.message}"[:200] for e in found]


class OpenAICompatibleClient:
    """Implements the ModelClient port.

    With a schema, the answer is validated and one repair is attempted. If it is still wrong, the text is returned
    with metadata["schema_valid"] = False, so that the caller can count it as an error instead of losing it.
    """

    def __init__(self, settings: Settings, *, timeout_s: float = 180.0, transport: httpx.BaseTransport | None = None):
        self.model = settings.model_name
        self._url = settings.model_base_url.rstrip("/") + "/chat/completions"
        self._timeout_s = timeout_s
        self._extra = dict(_NO_THINKING)
        self._http = httpx.Client(timeout=httpx.Timeout(timeout_s, connect=5.0), transport=transport)

    def close(self) -> None:
        self._http.close()

    def generate(self, messages: list[Message], *, json_schema: dict[str, Any] | None = None,
                 max_tokens: int = 512, temperature: float = 0, seed: int = 42) -> ModelResponse:
        chat = [m.model_dump() for m in messages]
        payload: dict[str, Any] = {"model": self.model, "messages": chat, "max_tokens": max_tokens,
                                   "temperature": temperature, "seed": seed, "stream": True,
                                   "stream_options": {"include_usage": True}}
        if json_schema:
            payload["response_format"] = {"type": "json_schema",
                                          "json_schema": {"name": "answer", "schema": json_schema, "strict": True}}
        deadline = time.perf_counter() + self._timeout_s
        answers = [self._ask(payload, deadline)]
        metadata: dict[str, Any] = {}
        if json_schema:
            errors = schema_errors(answers[0].text, json_schema)
            metadata["first_attempt_valid"] = not errors
            if errors:
                fix = ("Your answer does not respect the schema: " + "; ".join(errors[:_MAX_ERRORS_SHOWN])
                       + ". Answer again with only the corrected JSON object.")
                payload["messages"] = [*chat, {"role": "assistant", "content": answers[0].text or "(empty)"},
                                       {"role": "user", "content": fix}]
                try:
                    answers.append(self._ask(payload, deadline))
                    errors = schema_errors(answers[1].text, json_schema)
                except RequestRefused as exc:  # the repair is longer than the prompt: keep the first answer
                    errors.append(f"no repair: {exc}")
            metadata |= {"schema_valid": not errors, "schema_errors": errors[:_MAX_ERRORS_SHOWN]}
        last = answers[-1]
        metadata |= {"repaired": len(answers) > 1, "finish_reason": last.finish_reason}
        return ModelResponse(text=last.text, model=self.model, ttft_ms=answers[0].ttft_ms,
                             prompt_tokens=sum(a.prompt_tokens for a in answers),
                             completion_tokens=sum(a.completion_tokens for a in answers),
                             latency_ms=sum(a.latency_ms for a in answers), metadata=metadata)

    def _ask(self, payload: dict[str, Any], deadline: float) -> _Answer:
        """Send one request. Retry once when the server is unreachable or busy, or refuses the thinking fields."""
        extra = self._extra
        for last_try in (False, True):
            try:
                answer = self._stream(payload | extra, deadline)
                self._extra = extra  # given up only when the same request works without them
                return answer
            except httpx.TimeoutException as exc:
                raise ModelError(f"No complete answer from {self._url} within {self._timeout_s:.0f} s") from exc
            except httpx.HTTPStatusError as exc:
                status, body = exc.response.status_code, exc.response.text[:300]
                if last_try or not (status in (502, 503) or (status in (400, 422) and extra)):
                    kind = RequestRefused if status in (400, 413, 422) else ModelError
                    raise kind(f"The model server answered {status}: {body}") from exc
                if status in (400, 422):
                    extra = {}
            except (httpx.TransportError, ValueError, KeyError, TypeError) as exc:
                if last_try:
                    raise ModelError(f"Cannot use the model server at {self._url}: {exc!r}. Is it started?") from exc
            time.sleep(0.2)
        raise AssertionError("unreachable")

    def _stream(self, payload: dict[str, Any], deadline: float) -> _Answer:
        start = time.perf_counter()
        parts: list[str] = []
        first: float | None = None
        usage: dict[str, Any] = {}
        finish = None
        with self._http.stream("POST", self._url, json=payload) as response:
            if response.is_error:
                response.read()
                response.raise_for_status()
            for chunk in _chunks(response):
                if time.perf_counter() > deadline:  # httpx only limits the wait between two pieces
                    raise httpx.ReadTimeout("deadline passed")
                usage = chunk.get("usage") or usage
                for choice in chunk.get("choices") or []:
                    piece = (choice.get("delta") or choice.get("message") or {}).get("content")
                    if piece:
                        first = first or time.perf_counter()
                        parts.append(piece)
                    finish = choice.get("finish_reason") or finish
        end = time.perf_counter()
        return _Answer(text=clean_text("".join(parts)), prompt_tokens=int(usage.get("prompt_tokens") or 0),
                       completion_tokens=int(usage.get("completion_tokens") or 0),
                       ttft_ms=(first - start) * 1000 if first else None, latency_ms=(end - start) * 1000,
                       finish_reason=finish)


def _chunks(response: httpx.Response) -> Iterator[dict[str, Any]]:
    """Yield the pieces of a streamed answer. A server that ignores "stream" sends a single JSON object."""
    if "text/event-stream" not in response.headers.get("content-type", ""):
        yield json.loads(response.read())
        return
    for line in response.iter_lines():
        if line.startswith("data:"):
            data = line[5:].strip()
            if data == "[DONE]":
                return
            chunk = json.loads(data)
            if "error" in chunk:
                raise ValueError(f"error during generation: {chunk['error']}")
            yield chunk
