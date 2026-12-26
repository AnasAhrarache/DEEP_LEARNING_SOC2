"""Prove on this GPU every point that the experiments need. Each check is a real computation in its own process.

    python scripts/models/machine_check.py                 # all checks, about 15 minutes
    python scripts/models/machine_check.py nf4 vllm        # some of them

The results go to ~/cybersoc-check/machine_check.json. A failed check does not stop the next one.
"""
from __future__ import annotations

import argparse
import json
import platform
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

OUT = Path.home() / "cybersoc-check"
PREFIX = "RESULT "


def architecture() -> dict[str, Any]:
    import torch
    archs = torch.cuda.get_arch_list()
    a = torch.randn(2000, 2000, device="cuda")
    error = (a @ torch.linalg.inv(a) - torch.eye(2000, device="cuda")).abs().max().item()
    assert "sm_120" in archs, f"sm_120 is not in {archs}"
    assert error < 0.1, f"The matrix product is wrong: {error}"
    return {"torch": torch.__version__, "cuda": torch.version.cuda, "arch_list": archs, "largest_error": error}


def _load(precision: str) -> dict[str, Any]:
    from cybersoc.models.local import NAMES, LocalModel
    from cybersoc.shared.contracts import Message
    model = LocalModel(NAMES["small"], precision)
    kinds = sorted({type(p).__name__ for p in model.model.parameters()})
    answer = model.generate([Message(role="user", content="Name the capital of France in one word.")], max_tokens=16)
    assert "paris" in answer.text.lower(), answer.text
    return {"answer": answer.text, "parameter_types": kinds, "peak_gpu_mb": model.peak_gpu_mb()}


def nf4() -> dict[str, Any]:
    result = _load("int4")
    assert "Params4bit" in result["parameter_types"]
    return result


def int8() -> dict[str, Any]:
    result = _load("int8")
    assert "Int8Params" in result["parameter_types"]
    return result


def qlora() -> dict[str, Any]:
    script = Path(__file__).with_name("train.py")
    run = subprocess.run([sys.executable, str(script), "qwen", "--steps", "5"], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr[-1500:]
    result = json.loads(run.stdout[run.stdout.index("\n{\n") if "\n{\n" in run.stdout else run.stdout.index("{"):])
    assert result["steps"] == 5
    return {k: result[k] for k in ("model", "steps", "seconds", "peak_gpu_mb", "config", "alerts", "history")}


def attention() -> dict[str, Any]:
    from cybersoc.evaluation.raw import load_split
    from cybersoc.models.local import NAMES, LocalModel
    from cybersoc.models.prompts import build_messages
    messages, result = build_messages(load_split("validation")[0][0]), {}
    for kind in ("eager", "sdpa", "flash"):
        try:
            model = LocalModel(NAMES["small"], "bf16", attention=kind)
            answer = model.generate(messages, max_tokens=32, exact_length=True)
            result[kind] = {"ok": True, "latency_ms": round(answer.latency_ms, 1), "text": answer.text}
        except Exception as exc:
            result[kind] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}
    assert result["eager"]["ok"] and result["sdpa"]["ok"], result
    return result


def vllm() -> dict[str, Any]:
    """Start the real vLLM server and send it one alert with our own client."""
    import urllib.request

    from cybersoc.evaluation.raw import load_split
    from cybersoc.models.factory import create_model_client
    from cybersoc.models.local import NAMES, model_path
    from cybersoc.models.prompts import SCHEMA, build_messages
    from cybersoc.shared.factory import Settings
    log = OUT / "vllm_server.log"
    with log.open("w") as f:
        server = subprocess.Popen(
            [sys.executable, "-m", "vllm.entrypoints.cli.main", "serve", model_path(NAMES["small"]), "--host",
             "127.0.0.1", "--port", "8011", "--served-model-name", "small", "--max-model-len", "4096",
             "--gpu-memory-utilization", "0.75"], stdout=f, stderr=subprocess.STDOUT)
    try:
        for _ in range(300):
            assert server.poll() is None, log.read_text()[-1500:]
            try:
                urllib.request.urlopen("http://127.0.0.1:8011/health", timeout=2)
                break
            except OSError:
                time.sleep(1)
        else:
            raise AssertionError("vLLM was not ready after 5 minutes")
        settings = Settings(_env_file=None, model_base_url="http://127.0.0.1:8011/v1", model_name="small")
        answer = create_model_client(settings).generate(build_messages(load_split("validation")[0][0]),
                                                        json_schema=SCHEMA)
        assert answer.metadata["schema_valid"], answer.text
        return {"answer": answer.model_dump(mode="json")}
    finally:
        server.terminate()
        try:
            server.wait(30)
        except subprocess.TimeoutExpired:
            server.kill()


CHECKS = {f.__name__: f for f in (architecture, nf4, int8, qlora, attention, vllm)}


def machine() -> dict[str, Any]:
    def first(*command: str) -> str:
        try:
            return subprocess.run(command, capture_output=True, text=True, timeout=20).stdout.strip()
        except OSError as exc:
            return f"unknown ({exc})"
    memory = next(x for x in Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemTotal"))
    smi = shutil.which("nvidia-smi") or "/usr/lib/wsl/lib/nvidia-smi"
    return {"gpu": first(smi, "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader"),
            "ram_gb": round(int(memory.split()[1]) / 2**20, 1), "os": platform.platform(),
            "disk_free_gb": round(shutil.disk_usage(Path.home()).free / 2**30), "python": platform.python_version()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("checks", nargs="*", default=list(CHECKS), help=f"among {', '.join(CHECKS)}")
    parser.add_argument("--here", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if set(args.checks) - CHECKS.keys():
        parser.error(f"Choose among {', '.join(CHECKS)}")
    if args.here:
        print(PREFIX + json.dumps(CHECKS[args.checks[0]]()))
        return 0
    from cybersoc.models.local import versions
    OUT.mkdir(exist_ok=True)
    path = OUT / "machine_check.json"
    report = json.loads(path.read_text()) if path.exists() else {"checks": {}}
    report |= {"machine": machine(), "versions": versions()}
    for name in args.checks:
        start = time.perf_counter()
        run = subprocess.run([sys.executable, __file__, name, "--here"], capture_output=True, text=True)
        (OUT / f"{name}.log").write_text(run.stdout + "\n--- stderr ---\n" + run.stderr)
        line = next((x for x in run.stdout.splitlines() if x.startswith(PREFIX)), None)
        ok = run.returncode == 0 and line is not None
        report["checks"][name] = {"ok": ok, "seconds": round(time.perf_counter() - start, 1),
                                  "at": datetime.now(UTC).isoformat(timespec="seconds"),
                                  **(json.loads(line[len(PREFIX):]) if ok else {"error": run.stderr.strip()[-1500:]})}
        path.write_text(json.dumps(report, indent=2) + "\n")
        print(f"{name}: {'ok' if ok else 'FAILED, see ' + str(OUT / f'{name}.log')}", flush=True)
    return 0 if all(report["checks"][n]["ok"] for n in args.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
