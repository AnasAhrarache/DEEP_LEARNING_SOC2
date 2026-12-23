#!/usr/bin/env python3
"""Prepare the Ollama model for development. Run once before the first session."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

OLLAMA_BASE = "http://localhost:11434"
DEFAULT_MODEL = "qwen2.5:3b"
DEV_MODEL_NAME = "cybersoc-dev"
MODELFILE_TEMPLATE = """\
FROM {base_model}
PARAMETER num_ctx 8192
"""


def _ollama(path: str, method: str = "GET", json: dict | None = None) -> dict:
    url = f"{OLLAMA_BASE}{path}"
    with httpx.Client(timeout=300.0) as client:
        if method == "GET":
            r = client.get(url)
        else:
            r = client.post(url, json=json)
        r.raise_for_status()
        return r.json()


def check_ollama() -> bool:
    try:
        _ollama("/api/tags")
        return True
    except Exception:
        return False


def pull_model(model: str) -> None:
    print(f"Pulling {model} (this may take a few minutes)...")
    with httpx.Client(timeout=600.0) as client:
        with client.stream("POST", f"{OLLAMA_BASE}/api/pull", json={"name": model}) as r:
            r.raise_for_status()
            for line in r.iter_lines():
                if line:
                    import json
                    data = json.loads(line)
                    status = data.get("status", "")
                    if "pulling" in status or "verifying" in status or "success" in status:
                        print(f"  {status}")


def create_dev_model(base_model: str) -> None:
    """Use the command line: `ollama create -f` works in every version, while /api/create changed its fields."""
    print(f"Creating {DEV_MODEL_NAME} with num_ctx=8192...")
    with tempfile.TemporaryDirectory() as folder:
        modelfile = Path(folder) / "Modelfile"
        modelfile.write_text(MODELFILE_TEMPLATE.format(base_model=base_model), encoding="utf-8")
        try:
            result = subprocess.run(
                ["ollama", "create", DEV_MODEL_NAME, "-f", str(modelfile)],
                env={**os.environ, "OLLAMA_HOST": OLLAMA_BASE},  # the same server as the HTTP calls
                capture_output=True, text=True, encoding="utf-8", errors="replace",
            )
        except FileNotFoundError:
            sys.exit("ERROR: the 'ollama' command is not in PATH. Reopen the terminal or reinstall Ollama.")
    if result.returncode != 0:
        sys.exit(f"ERROR: 'ollama create' failed:\n{result.stderr.strip()}")
    print(f"  Created {DEV_MODEL_NAME}")


def test_model() -> None:
    print(f"Testing {DEV_MODEL_NAME}...")
    t0 = time.perf_counter()
    result = _ollama("/api/generate", "POST", {
        "model": DEV_MODEL_NAME,
        "prompt": "Reply with exactly one word: ready",
        "stream": False,
    })
    latency_ms = (time.perf_counter() - t0) * 1000
    response = result.get("response", "").strip()
    print(f"  Response: {response!r}")
    print(f"  Latency: {latency_ms:.0f} ms")


def main() -> None:
    parser = argparse.ArgumentParser(description="Set up Ollama for CyberSOC development")
    parser.add_argument("--model", default=DEFAULT_MODEL,
                        help=f"Base model to pull (default: {DEFAULT_MODEL})")
    args = parser.parse_args()

    print("=== CyberSOC Ollama setup ===")

    if not check_ollama():
        print(
            "ERROR: Ollama is not running.\n"
            "Install from https://ollama.com and start it with: ollama serve\n"
            "Then re-run this script."
        )
        sys.exit(1)

    print(f"Ollama is running at {OLLAMA_BASE}")

    # Check if base model already pulled
    tags = _ollama("/api/tags").get("models", [])
    pulled_names = [m["name"] for m in tags]
    if args.model not in pulled_names and f"{args.model}:latest" not in pulled_names:
        pull_model(args.model)
    else:
        print(f"{args.model} already present, skipping pull.")

    create_dev_model(args.model)
    test_model()
    print("\nDone. Set MODEL_BACKEND=basic and MODEL_NAME=cybersoc-dev in your .env.")


if __name__ == "__main__":
    main()
