"""The server, the GPU experiments, the training data and the Kaggle kernel, with a fake model and without PyTorch."""
import importlib.util
import json
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from cybersoc.evaluation import gpu, report
from cybersoc.evaluation.plan import BY_ID
from cybersoc.evaluation.raw import ROOT, load_split
from cybersoc.models.client import ModelError, OpenAICompatibleClient
from cybersoc.models.local import Answer, _Streamer
from cybersoc.models.prompts import SCHEMA, build_messages, shorten_alert
from cybersoc.models.server import create_server
from cybersoc.shared.contracts import Alert, Message
from cybersoc.shared.factory import Settings

GOOD = json.dumps({"verdict": "benign", "severity": "low", "summary": "Fine: é ✓", "confidence": 0.9})
FACTS = {"hardware": "fake card", "versions": {}}


def load_script(path):
    spec = importlib.util.spec_from_file_location(path.replace("/", "_"), ROOT / f"{path}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeModel:
    def __init__(self, text=GOOD):
        self.text, self.calls, self.running, self.most_running = text, [], 0, 0

    def count(self, messages):
        return sum(len(m.content.split()) for m in messages)

    def generate(self, messages, *, on_text=None, **options):
        self.calls.append((messages, options))
        self.running += 1
        self.most_running = max(self.most_running, self.running)
        time.sleep(0.01)
        try:
            if self.text == "crash":
                raise RuntimeError("secret detail")
            for i in range(0, len(self.text), 7):
                if on_text:
                    on_text(self.text[i:i + 7])
                if self.text.startswith("half") and i:
                    raise RuntimeError("secret detail")
            return Answer(self.text, 100, 20, 5.0, 50.0)
        finally:
            self.running -= 1

    def generate_batch(self, batch, *, max_tokens):
        self.calls.append(([m[-1].content for m in batch], max_tokens))
        return Answer("", 100 * len(batch), max_tokens * len(batch), None, 50.0)

    def reset_cache(self):
        self.calls.append("reset")

    def peak_gpu_mb(self):
        return 123.0


# ---------- the server, with our real client ----------
@pytest.fixture
def serve():
    servers = []

    def start(model, context=8192):
        server = create_server(model, "fake", port=0, context=context)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}/v1"
    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def client(url):
    return OpenAICompatibleClient(Settings(_env_file=None, model_base_url=url, model_name="fake"), timeout_s=10)


def test_client_and_server_work_together(serve):
    model = FakeModel()
    messages = build_messages(load_split("test")[0][0])
    answer = client(serve(model)).generate(messages, json_schema=SCHEMA, max_tokens=99, seed=7)
    assert answer.text == GOOD
    assert answer.metadata["schema_valid"] and not answer.metadata["repaired"]
    assert (answer.prompt_tokens, answer.completion_tokens, answer.metadata["finish_reason"]) == (100, 20, "stop")
    assert answer.ttft_ms and answer.ttft_ms <= answer.latency_ms
    received, options = model.calls[0]
    assert received == messages
    assert options == {"max_tokens": 99, "temperature": 0, "top_p": 1, "seed": 7, "schema": SCHEMA}


def test_server_without_streaming_and_other_addresses(serve):
    url = serve(FakeModel())
    body = {"messages": [{"role": "user", "content": "hi"}]}
    data = httpx.post(f"{url}/chat/completions", json=body).json()
    assert data["choices"][0]["message"]["content"] == GOOD and data["usage"]["total_tokens"] == 120
    assert httpx.get(f"{url}/models").json()["data"][0]["id"] == "fake"
    assert httpx.get(url.replace("/v1", "/health")).json()["status"] == "ok"
    assert httpx.get(f"{url}/other").status_code == httpx.post(f"{url}/other", json={}).status_code == 404


@pytest.mark.parametrize("body", [b"{", b"{}", b'{"messages": []}', b'{"messages": [{"role": "x", "content": ""}]}',
                                  b'{"messages": [{"role": "user", "content": "a"}], "max_tokens": 0}'])
def test_server_refuses_a_wrong_request(serve, body):
    response = httpx.post(f"{serve(FakeModel())}/chat/completions", content=body)
    assert response.status_code == 400 and response.json()["error"]["message"]


def test_server_refuses_a_prompt_that_is_too_long(serve):
    model = FakeModel()
    with pytest.raises(ModelError, match="does not fit"):
        client(serve(model, context=100)).generate([Message(role="user", content="a " * 90)], max_tokens=20)
    assert not model.calls


@pytest.mark.parametrize("text", ["crash", "half of an answer"])
def test_a_crash_is_reported_without_details_and_the_server_goes_on(serve, text):
    model = FakeModel(text)
    c = client(serve(model))
    with pytest.raises(ModelError) as error:
        c.generate([Message(role="user", content="a")])
    assert "secret" not in str(error.value)
    model.text = GOOD
    assert c.generate([Message(role="user", content="a")]).text == GOOD


def test_one_generation_at_a_time(serve):
    model = FakeModel()
    url = serve(model)
    threads = [threading.Thread(target=lambda: client(url).generate([Message(role="user", content="a")]))
               for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert (len(model.calls), model.most_running) == (5, 1)


def test_streamer_waits_for_complete_characters():
    class Tokens(list):
        def flatten(self):
            return self

        def tolist(self):
            return list(self)
    tokenizer = SimpleNamespace(decode=lambda ids, **_: bytes(ids).decode(errors="replace"))
    sent = []
    streamer = _Streamer(tokenizer, sent.append)
    streamer.put(Tokens(b"the prompt"))
    for byte in "aé✓".encode():
        streamer.put(Tokens([byte]))
    streamer.flush()
    assert sent == ["a", "é", "✓"] and streamer.ttft_ms is not None


# ---------- the experiments ----------
def test_quality_run_resumes_and_is_scored(tmp_path):
    plan = BY_ID["M1"]
    raw, alerts = gpu.open_raw(plan, tmp_path, "test", FACTS)
    raw.add("prediction", alert_id=alerts[0].id, text="cut")
    model = FakeModel()
    raw, alerts = gpu.open_raw(plan, tmp_path, "test", FACTS)
    gpu.run(plan, raw, model, alerts)
    assert len(raw.of_kind("prediction")) == 55 and len(raw.of_kind("speed")) == 30
    assert len(model.calls) == 54 + 2 + 30
    assert all(options == {"max_tokens": 512} for _, options in model.calls)  # no schema: the format is measured
    result = report.load(plan, tmp_path).result
    assert result.metrics["valid_json_rate"].value == pytest.approx(54 / 55)
    assert result.metrics["peak_gpu_mb"].value == 123


def test_a_try_on_a_few_alerts_is_not_a_result(tmp_path):
    raw, alerts = gpu.open_raw(BY_ID["P1"], tmp_path, "test", FACTS)
    gpu.run(BY_ID["P1"], raw, FakeModel(), alerts[:3])
    result = report.load(BY_ID["P1"], tmp_path).result
    assert result.status == "not_run" and "3 of 55" in result.reason


@pytest.mark.parametrize(("id_", "cache"), [("K1", True), ("K2", False), ("S2-eager", True)])
def test_speed_runs_differ_only_in_their_setting(tmp_path, id_, cache):
    raw, alerts = gpu.open_raw(BY_ID[id_], tmp_path, "test", FACTS)
    model = FakeModel()
    gpu.run(BY_ID[id_], raw, model, alerts)
    assert len(raw.of_kind("speed")) == 30
    assert all(o["use_cache"] is cache and o["exact_length"] for _, o in model.calls)
    assert report.load(BY_ID[id_], tmp_path).result.n == 10


def test_batches_never_reuse_their_own_prompt(tmp_path):
    raw, alerts = gpu.open_raw(BY_ID["S1-vllm-b8-prefix"], tmp_path, "test", FACTS)
    model = FakeModel()
    gpu.run(BY_ID["S1-vllm-b8-prefix"], raw, model, alerts)
    counted = [c for c in model.calls[1:]]
    assert counted[0::4] == ["reset"] * 3
    warm, first, second = counted[1:4]
    assert len(warm[0]) == 1 and len(first[0]) == len(second[0]) == 8
    assert not set(warm[0]) & {*first[0], *second[0]}
    result = report.load(BY_ID["S1-vllm-b8-prefix"], tmp_path).result
    assert result.metrics["tokens_per_s"].value == pytest.approx(8 * 128 / 0.05)


def test_the_command_records_a_failure_as_the_reason(tmp_path):
    """There is no PyTorch in the application environment, so a real start fails here."""
    if importlib.util.find_spec("torch"):
        pytest.skip("PyTorch is installed")
    run = subprocess.run([sys.executable, ROOT / "experiments" / "run_gpu.py", "K1", "--out", tmp_path],
                         capture_output=True, text=True, timeout=60)
    assert run.returncode == 1
    assert "No module named 'torch'" in report.load(BY_ID["K1"], tmp_path).result.reason


def test_the_application_does_not_import_pytorch():
    code = ("import sys, cybersoc.models.factory, cybersoc.models.local, cybersoc.models.server, "
            "cybersoc.evaluation.report; assert not {'torch', 'transformers'} & set(sys.modules)")
    subprocess.run([sys.executable, "-c", code], check=True, timeout=60)


# ---------- training data ----------
class WordTokenizer:
    """One token per word, so that lengths are easy to read."""
    def __call__(self, text, **_):
        return {"input_ids": [hash(w) % 1000 + 2 for w in text.split()]}

    def apply_chat_template(self, messages, **options):
        assert options["enable_thinking"] is False and options["add_generation_prompt"]
        return "\n".join(m["content"] for m in messages)


def test_training_examples_learn_only_the_answer_and_never_cut_it():
    train = load_script("scripts/models/train")
    complete, counts = train.make_examples(WordTokenizer(), 1, 10_000)
    assert counts == {"complete": 653, "shortened": 0, "left_out": 0}
    limit = sorted(len(e["input_ids"]) for e in complete)[-20]
    examples, counts = train.make_examples(WordTokenizer(), 1, limit)
    assert counts["shortened"] + counts["left_out"] > 0 and sum(counts.values()) == 653
    for e in examples:
        assert len(e["input_ids"]) == len(e["labels"]) <= limit
        start = next(i for i, x in enumerate(e["labels"]) if x != -100)
        assert e["labels"][start:] == e["input_ids"][start:] and e["labels"][-1] == 1


def test_shorten_alert():
    alert = Alert(id="alert:1", timestamp="2026-01-01T00:00:00Z", source="s", title="t", description="d",
                  events=[{"id": "evt:1-1", "timestamp": "2026-01-01T00:00:00Z", "message": "a" * 500},
                          {"id": "evt:1-2", "timestamp": "2026-01-01T00:00:00Z", "message": "short"}])
    assert shorten_alert(alert, lambda a: True) is alert
    short = shorten_alert(alert, lambda a: len(a.events[0].message) < 300)
    assert [e.message for e in short.events] == ["a" * 250 + "...", "short"]
    assert shorten_alert(alert, lambda a: False) is None


# ---------- Kaggle ----------
def test_colab_notebook_holds_the_same_kernel(tmp_path):
    kaggle = load_script("kaggle/build")
    notebook = json.loads(kaggle.build_colab(tmp_path).read_text())
    cells = ["".join(c["source"]) for c in notebook["cells"]]
    assert cells[1] == "%%writefile /content/kernel.py\n" + kaggle.kernel_script(smoke=False)
    assert [i for c in cells[2:] for i in ("P1", "P2", "P3") if f'"CYBERSOC_RUNS"] = "{i}"' in c] == ["P3", "P1", "P2"]


def test_kaggle_kernel_holds_all_it_needs(tmp_path, monkeypatch):
    load_script("kaggle/build").build("someone", True, tmp_path / "build")
    settings = json.loads((tmp_path / "build" / "kernel-metadata.json").read_text())
    assert settings["is_private"] is True and settings["id"] == "someone/cybersoc-precision"
    monkeypatch.setenv("CYBERSOC_WORK", str(tmp_path))
    monkeypatch.setenv("CYBERSOC_CODE", str(tmp_path / "code"))
    spec = importlib.util.spec_from_file_location("kernel", tmp_path / "build" / "kernel.py")
    kernel = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kernel)
    commands = []
    monkeypatch.setattr(kernel.subprocess, "run", lambda command, **options: commands.append((command, options)) or
                        SimpleNamespace(returncode=0, stdout=""))
    assert kernel.main() == 0
    command, options = commands[-1]
    assert command[-4:] == ["--out", str(tmp_path / "smoke"), "--limit", "3"]
    code = "from cybersoc.evaluation.raw import load_split, git_commit; print(len(load_split('test')[0]), git_commit())"
    monkeypatch.undo()
    shown = subprocess.run([sys.executable, "-c", code], env=options["env"], capture_output=True, text=True, timeout=60)
    assert shown.stdout.split() == ["55", kernel.COMMIT], shown.stderr
