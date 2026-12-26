#!/usr/bin/env python3
"""Say whether the model server of .env answers and has the model. Exit code 1 when it does not."""
from __future__ import annotations

import ipaddress
import sys
from urllib.parse import urlsplit

import httpx

from cybersoc.shared.factory import Settings


def is_private(host: str) -> bool:
    """True for this computer and private addresses. A name that is not an address cannot be judged here."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def main() -> int:
    settings = Settings()
    if settings.model_backend == "mock":
        print("Model: mock, no server needed")
        return 0
    base = settings.model_base_url.rstrip("/")
    host = urlsplit(base).hostname or ""
    if not is_private(host):
        print(f"WARNING: {host} is not a private address. The server has no password and the prompts are not encrypted.")
    try:
        answer = httpx.get(f"{base}/models", timeout=5)  # Ollama, vLLM and our own server all have it
        answer.raise_for_status()
        names = [m["id"] for m in answer.json().get("data") or []]
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        print(f"Model: no usable answer from {base} ({type(exc).__name__}). Start Ollama or scripts/models/serve.py, "
              "or change MODEL_BASE_URL in .env")
        return 1
    if settings.model_name not in names and f"{settings.model_name}:latest" not in names:
        print(f"Model: {base} answers but does not have '{settings.model_name}'. It has: {', '.join(names) or 'none'}. "
              "For the Ollama model of the team: python scripts/shared/setup_ollama.py")
        return 1
    print(f"Model: '{settings.model_name}' is available at {base}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
