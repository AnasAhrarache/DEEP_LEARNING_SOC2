"""A small OpenAI-compatible server around one local model. scripts/models/serve.py starts it.

It answers one request at a time, because one 8 GB card runs one 4-bit model. It has no authentication, so it
listens on 127.0.0.1 only unless told otherwise.
"""
from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from cybersoc.shared.contracts import Message

log = logging.getLogger(__name__)
MAX_BODY = 4_000_000


class Engine(Protocol):
    def count(self, messages: list[Message]) -> int: ...
    def generate(self, messages: list[Message], *, max_tokens: int, temperature: float, top_p: float, seed: int,
                 schema: dict[str, Any] | None, on_text: Callable[[str], None] | None) -> Any: ...


class ChatRequest(BaseModel):
    """The fields that this server uses. It ignores the others, as OpenAI-compatible servers usually do."""
    model_config = ConfigDict(extra="ignore")
    messages: list[Message] = Field(min_length=1)
    model: str = ""
    max_tokens: int = Field(default=512, ge=1)
    temperature: float = Field(default=0, ge=0, le=2)
    top_p: float = Field(default=1, gt=0, le=1)
    seed: int = 42
    stream: bool = False
    response_format: dict[str, Any] | None = None

    @property
    def schema(self) -> dict[str, Any] | None:
        if (self.response_format or {}).get("type") != "json_schema":
            return None
        return (self.response_format.get("json_schema") or {}).get("schema")


def create_server(engine: Engine, name: str, *, host: str = "127.0.0.1", port: int = 8001,
                  context: int = 8192) -> ThreadingHTTPServer:
    busy = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            if self.path == "/health":
                self._json(200, {"status": "ok", "model": name, "context": context})
            elif self.path == "/v1/models":
                self._json(200, {"object": "list", "data": [{"id": name, "object": "model", "owned_by": "local"}]})
            else:
                self._error(404, "Unknown address")

        def do_POST(self) -> None:
            length = self.headers.get("Content-Length", "")
            if not length.isdigit() or int(length) > MAX_BODY:
                self.close_connection = True
                return self._error(413 if length.isdigit() else 411, "The body is missing or too large")
            body = self.rfile.read(int(length))
            if self.path != "/v1/chat/completions":
                return self._error(404, "Unknown address")
            try:
                request = ChatRequest.model_validate_json(body)
            except ValidationError as exc:
                return self._error(400, "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}"
                                                  for e in exc.errors()[:3]))
            used = engine.count(request.messages)
            if used + request.max_tokens > context:
                return self._error(400, f"The prompt has {used} tokens. With max_tokens={request.max_tokens} it does "
                                        f"not fit in the context of {context} tokens")
            with busy:
                self._answer(request)

        def _answer(self, request: ChatRequest) -> None:
            base = {"id": f"chatcmpl-{uuid.uuid4().hex[:12]}", "created": int(time.time()), "model": name}
            started = False

            def send(delta: dict[str, Any], finish: str | None = None) -> None:
                self._event(base | {"object": "chat.completion.chunk",
                                    "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})

            def on_text(text: str) -> None:
                nonlocal started
                if not started:
                    self._start_stream()
                    started = True
                send({"content": text})
            try:
                answer = engine.generate(request.messages, max_tokens=request.max_tokens,
                                         temperature=request.temperature, top_p=request.top_p, seed=request.seed,
                                         schema=request.schema, on_text=on_text if request.stream else None)
            except (BrokenPipeError, ConnectionError):  # the client left: this also stopped the generation
                self.close_connection = True
                return
            except Exception as exc:
                log.exception("Generation failed")
                error = {"error": {"message": f"Generation failed: {type(exc).__name__}", "type": "server_error"}}
                if started:
                    self._event(error)
                    self.close_connection = True
                else:
                    self._json(500, error)
                return
            usage = {"prompt_tokens": answer.prompt_tokens, "completion_tokens": answer.completion_tokens,
                     "total_tokens": answer.prompt_tokens + answer.completion_tokens}
            if not request.stream:
                message = {"role": "assistant", "content": answer.text}
                return self._json(200, base | {"object": "chat.completion", "usage": usage, "choices": [
                    {"index": 0, "message": message, "finish_reason": answer.finish_reason}]})
            if not started:
                self._start_stream()
            send({}, answer.finish_reason)
            self._event(base | {"object": "chat.completion.chunk", "choices": [], "usage": usage})
            self.wfile.write(b"data: [DONE]\n\n")

        # ---------- writing ----------
        def _start_stream(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")  # the end of the connection is the end of the stream
            self.end_headers()
            self.close_connection = True

        def _event(self, data: dict[str, Any]) -> None:
            self.wfile.write(f"data: {json.dumps(data, ensure_ascii=False)}\n\n".encode())
            self.wfile.flush()

        def _json(self, status: int, data: dict[str, Any]) -> None:
            body = json.dumps(data, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, message: str) -> None:
            self._json(status, {"error": {"message": message, "type": "invalid_request_error"}})

        def log_message(self, format: str, *args: Any) -> None:
            log.info(format, *args)

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    return Server((host, port), Handler)
