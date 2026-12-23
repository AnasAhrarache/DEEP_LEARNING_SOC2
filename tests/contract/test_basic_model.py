"""check_server of the basic model client, against a fake Ollama answer (no network)."""
from __future__ import annotations

import httpx
import pytest

from cybersoc.shared import basic_model
from cybersoc.shared.factory import Settings


@pytest.mark.parametrize("wanted,listed,ok", [
    ("cybersoc-dev", "cybersoc-dev:latest", True),
    ("cybersoc-dev:latest", "cybersoc-dev:latest", True),
    ("cybersoc-dev:latest", "cybersoc-dev", True),
    ("qwen2.5:3b", "qwen2.5:3b", True),
    ("localhost:5000/cybersoc-dev", "localhost:5000/cybersoc-dev:latest", True),
    ("cybersoc-dev", "cybersoc-dev:v2", False),  # another tag is another model
    ("qwen2.5", "qwen2.5:3b", False),
    ("cybersoc-dev", "cybersoc-dev-2:latest", False),
])
def test_check_server_treats_no_tag_as_latest(monkeypatch, wanted, listed, ok):
    def fake_get(url, **kwargs):
        assert url == "http://localhost:11434/api/tags"
        return httpx.Response(200, json={"models": [{"name": listed}]}, request=httpx.Request("GET", url))

    monkeypatch.setattr(basic_model.httpx, "get", fake_get)
    settings = Settings(_env_file=None, model_name=wanted, model_base_url="http://localhost:11434/v1")
    found, message = basic_model.check_server(settings)
    assert found is ok, message
