"""Runs on Kaggle or Colab: experiments P1, P2 and P3. Do not run this file here: kaggle/build.py makes the real one."""
import base64
import importlib.util
import io
import os
import subprocess
import sys
import zipfile
from pathlib import Path

BUNDLE = None  # filled in by kaggle/build.py
COMMIT = None  # filled in by kaggle/build.py
SMOKE = None  # filled in by kaggle/build.py

WORK = Path(os.environ.get("CYBERSOC_WORK", "/kaggle/working"))
CODE = Path(os.environ.get("CYBERSOC_CODE", "/kaggle/temp/cybersoc"))
NEEDED = {"bitsandbytes": "bitsandbytes", "transformers": "transformers", "accelerate": "accelerate",
          "pydantic_settings": "pydantic-settings", "jsonschema": "jsonschema", "httpx": "httpx"}


def main() -> int:
    CODE.mkdir(parents=True, exist_ok=True)
    zipfile.ZipFile(io.BytesIO(base64.b64decode(BUNDLE))).extractall(CODE)
    missing = [package for module, package in NEEDED.items() if importlib.util.find_spec(module) is None]
    if missing:  # keep the PyTorch of Kaggle: install only what is not there
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", *missing], check=True)
    env = os.environ | {"PYTHONPATH": str(CODE / "src"), "CUDA_VISIBLE_DEVICES": "0", "CYBERSOC_GIT_COMMIT": COMMIT,
                        "TOKENIZERS_PARALLELISM": "false"}
    frozen = subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True, check=True).stdout
    (WORK / "kaggle_versions.txt").write_text(frozen)
    command = [sys.executable, str(CODE / "experiments" / "run_gpu.py"),
               *os.environ.get("CYBERSOC_RUNS", "P").split(), "--out", str(WORK)]
    if SMOKE:
        command = [*command[:-1], str(WORK / "smoke"), "--limit", "3"]
    return subprocess.run(command, env=env).returncode


if __name__ == "__main__":
    sys.exit(main())
