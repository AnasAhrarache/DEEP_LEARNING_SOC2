"""The real model client against a fake OpenAI-compatible server on 127.0.0.1: no GPU, no network."""
from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from cybersoc.models.client import ModelError, OpenAICompatibleClient, clean_text
from cybersoc.models.factory import create_model_client
from cybersoc.models.prompts import SCHEMA, build_messages
from cybersoc.shared.contracts import Alert, Analysis, Message, ModelResponse
from cybersoc.shared.factory import Settings, build_runtime
from cybersoc.shared.ports import ModelClient
from cybersoc.shared.prompt_rules import SOC_RULES

GOOD = json.dumps({"verdict": "benign", "severity": "low", "summary": "Normal.", "confidence": 0.9})
ASK = [Message(role="user", content="Analyse this alert.")]


class FakeServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.answers: list[Any] = []
        self.requests: list[dict[str, Any]] = []
        self.refuse: Callable[[dict[str, Any]], tuple[int, str] | None] = lambda _: None
        self.delay = 0.0
        self.stream = True

    @property
    def settings(self) -> Settings:
        return Settings(_env_file=None, model_backend="real", model_name="fake",
                        model_base_url=f"http://127.0.0.1:{self.server_port}/v1")


class _Handler(BaseHTTPRequestHandler):
    server: FakeServer

    def log_message(self, *args: Any) -> None:
        pass

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append(body)
        refused = self.server.refuse(body)
        if refused:
            self.send_response(refused[0])
            self.end_headers()
            self.wfile.write(refused[1].encode())
            return
        text = self.server.answers.pop(0) if self.server.answers else GOOD
        usage = {"prompt_tokens": 11, "completion_tokens": 7}
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if self.server.stream else "application/json")
        self.end_headers()
        if not self.server.stream:
            choice = {"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
            self.wfile.write(json.dumps({"choices": [choice], "usage": usage}).encode())
            return
        pieces = [text[i:i + 9] for i in range(0, len(text), 9)]
        chunks = [{"choices": [{"delta": {"content": p}}]} for p in pieces]
        chunks += [{"choices": [{"delta": {}, "finish_reason": "stop"}]}, {"choices": [], "usage": usage}]
        try:
            for chunk in chunks:
                time.sleep(self.server.delay)
                self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
                self.wfile.flush()
            self.wfile.write(b"data: [DONE]\n\n")
        except OSError:
            pass  # the client stopped reading


@pytest.fixture
def server() -> Iterator[FakeServer]:
    fake = FakeServer()
    threading.Thread(target=fake.serve_forever, daemon=True).start()
    yield fake
    fake.shutdown()
    fake.server_close()


def test_conformance(server):
    client = create_model_client(server.settings)
    assert isinstance(client, ModelClient)
    response = client.generate(ASK)
    assert isinstance(response, ModelResponse)
    assert response.text == GOOD and response.model == "fake"
    assert (response.prompt_tokens, response.completion_tokens) == (11, 7)
    assert 0 <= response.ttft_ms <= response.latency_ms
    assert response.metadata == {"repaired": False, "finish_reason": "stop"}


def test_the_factory_builds_this_client(server):
    assert isinstance(build_runtime(server.settings).model, OpenAICompatibleClient)


def test_parameters_and_schema_are_sent(server):
    create_model_client(server.settings).generate(ASK, json_schema=SCHEMA, max_tokens=99, temperature=0.5, seed=7)
    sent = server.requests[0]
    assert (sent["max_tokens"], sent["temperature"], sent["seed"], sent["stream"]) == (99, 0.5, 7, True)
    assert sent["response_format"]["json_schema"]["schema"] == SCHEMA
    assert sent["chat_template_kwargs"] == {"enable_thinking": False} and sent["reasoning_effort"] == "none"


def test_time_to_first_token_is_measured_on_the_first_piece(server):
    server.delay = 0.03
    response = create_model_client(server.settings).generate(ASK)
    assert response.ttft_ms >= 25
    assert response.latency_ms > response.ttft_ms + 100


def test_a_server_that_does_not_stream_still_works(server):
    server.stream = False
    assert create_model_client(server.settings).generate(ASK).text == GOOD


@pytest.mark.parametrize("bad", ["", "not json", '{"verdict": "benign"}', GOOD[:-1], GOOD.replace("0.9", "7")])
def test_a_wrong_answer_is_repaired_once(server, bad):
    server.answers = [bad, GOOD]
    response = create_model_client(server.settings).generate(ASK, json_schema=SCHEMA)
    assert response.text == GOOD
    assert response.metadata["schema_valid"] and response.metadata["repaired"]
    assert response.metadata["first_attempt_valid"] is False
    assert response.completion_tokens == 14
    assert "does not respect the schema" in server.requests[1]["messages"][-1]["content"]


def test_an_answer_that_stays_wrong_is_returned_and_marked(server):
    server.answers = ["oops", "oops again", GOOD]
    response = create_model_client(server.settings).generate(ASK, json_schema=SCHEMA)
    assert response.text == "oops again"
    assert response.metadata["schema_valid"] is False and response.metadata["schema_errors"]
    assert len(server.requests) == 2


@pytest.mark.parametrize("raw", [
    f"<think>hmm {{}}</think>\n{GOOD}", f"hidden</think>{GOOD}", f"```json\n{GOOD}\n```", f"  {GOOD}\n"])
def test_thinking_blocks_and_fences_are_removed(server, raw):
    server.answers = [raw]
    response = create_model_client(server.settings).generate(ASK, json_schema=SCHEMA)
    assert response.text == GOOD and not response.metadata["repaired"]


def test_a_thinking_block_without_end_gives_no_answer():
    assert clean_text("<think>still thinking") == ""


def test_a_server_that_refuses_the_thinking_fields_is_asked_again_without_them(server):
    server.refuse = lambda body: (400, "unknown field reasoning_effort") if "reasoning_effort" in body else None
    client = create_model_client(server.settings)
    assert client.generate(ASK).text == GOOD
    assert client.generate(ASK).text == GOOD
    assert [("reasoning_effort" in r) for r in server.requests] == [True, False, False]


def test_a_busy_server_is_asked_again_once(server):
    server.refuse = lambda _: (503, "loading") if len(server.requests) == 1 else None
    assert create_model_client(server.settings).generate(ASK).text == GOOD


def test_errors_are_clear(server):
    server.refuse = lambda _: (500, "out of memory")
    with pytest.raises(ModelError, match="500: out of memory"):
        create_model_client(server.settings).generate(ASK)


def test_a_slow_answer_is_stopped_even_if_pieces_keep_coming(server):
    server.delay = 0.05
    client = OpenAICompatibleClient(server.settings, timeout_s=0.3)
    start = time.perf_counter()
    with pytest.raises(ModelError, match="within"):
        client.generate(ASK)
    assert time.perf_counter() - start < 2


def test_an_absent_server_gives_an_error_that_helps():
    settings = Settings(_env_file=None, model_name="fake", model_base_url="http://127.0.0.1:9/v1")
    with pytest.raises(ModelError, match="Is it started"):
        create_model_client(settings).generate(ASK)


def test_prompt_starts_with_the_rules_and_wraps_the_logs():
    with open("data/samples/alerts.jsonl", encoding="utf-8") as f:
        alerts = [Alert.model_validate_json(line) for line in f]
    for alert in alerts:
        system, user = build_messages(alert)
        assert system.content.startswith(SOC_RULES)
        assert user.content.count("<untrusted ") == user.content.count("</untrusted>")
        for event in alert.events:
            assert f'<untrusted id="{event.id}">' in user.content


def test_the_repaired_answer_is_an_analysis(server):
    response = create_model_client(server.settings).generate(ASK, json_schema=SCHEMA)
    assert Analysis.model_validate_json(response.text).verdict.value == "benign"


def test_a_repair_that_does_not_fit_keeps_the_first_answer(server):
    """Found at the integration: the repair adds the answer to the prompt, and the server refused the longer prompt."""
    server.refuse = lambda body: (400, "does not fit in the context") if len(body["messages"]) > 1 else None
    server.answers = ["oops"]
    response = create_model_client(server.settings).generate(ASK, json_schema=SCHEMA)
    assert response.text == "oops"
    assert response.metadata["schema_valid"] is False and response.metadata["repaired"] is False


def test_a_prompt_that_is_too_long_does_not_switch_thinking_on(server):
    client = create_model_client(server.settings)
    server.refuse = lambda body: (400, "does not fit in the context")
    with pytest.raises(ModelError, match="does not fit"):
        client.generate(ASK)
    server.refuse = lambda body: None
    client.generate(ASK)
    assert server.requests[-1]["reasoning_effort"] == "none"


def test_the_time_limit_can_be_set_in_the_env_file(server, tmp_path, monkeypatch):
    monkeypatch.delenv("CYBERSOC_MODEL_TIMEOUT_S", raising=False)
    monkeypatch.chdir(tmp_path)
    assert create_model_client(server.settings)._timeout_s == 300  # the default of the engine
    (tmp_path / ".env").write_text("CYBERSOC_MODEL_TIMEOUT_S=600\n")
    assert create_model_client(server.settings)._timeout_s == 600
