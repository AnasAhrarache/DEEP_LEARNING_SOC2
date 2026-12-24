#!/usr/bin/env python3
"""Run the Playwright tests against the built application, on a temporary database.

    python scripts/platform/e2e.py [--screenshots DIR]

Uses the mock engine, the real guard and audit log, and the real Docker sandbox. Your own database,
accounts and .env are not used.
"""
from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser(description="End-to-end tests")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        env = os.environ | {
            "DATABASE_PATH": f"{folder}/e2e.db", "PLATFORM_PORT": str(port),
            "MODEL_BACKEND": "mock", "RETRIEVER_BACKEND": "mock", "GRAPH_BACKEND": "mock",
            "ENGINE_BACKEND": "mock", "GUARD_BACKEND": "real", "AUDIT_BACKEND": "real",
            "ALERTS_PATH": "data/samples/alerts.jsonl", "RESULTS_PATH": "data/samples/results_summary.json",
            "E2E_URL": f"http://127.0.0.1:{port}", "E2E_ACCOUNTS": f"{folder}/demo_accounts.json",
        }
        if args.screenshots:
            env["E2E_SCREENSHOTS"] = str(args.screenshots.resolve())
        subprocess.run([sys.executable, "-m", "cybersoc.api.create_users"], cwd=ROOT, env=env, check=True,
                       stdout=subprocess.DEVNULL)
        with open(Path(folder) / "server.log", "w+", encoding="utf-8") as log:
            server = subprocess.Popen([sys.executable, "-m", "cybersoc.api"], cwd=ROOT, env=env,
                                      stdout=log, stderr=subprocess.STDOUT)
            try:
                for _ in range(100):
                    try:
                        httpx.get(f"http://127.0.0.1:{port}/api/health").raise_for_status()
                        break
                    except httpx.HTTPError:
                        time.sleep(0.2)
                else:
                    log.seek(0)
                    print(log.read(), file=sys.stderr)
                    return 1
                npx = shutil.which("npx") or "npx"
                return subprocess.run([npx, "playwright", "test"], cwd=ROOT / "frontend", env=env).returncode
            finally:
                server.terminate()
                server.wait(10)


if __name__ == "__main__":
    sys.exit(main())
