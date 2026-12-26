"""Make the private Kaggle kernel for P1, P2 and P3 (FP16, INT8 and INT4 on one T4).

    python kaggle/build.py --user <your Kaggle name> --smoke      # 10-minute try, 3 alerts
    kaggle kernels push -p kaggle/build --accelerator NvidiaTeslaT4 --timeout 900
    kaggle kernels status <your Kaggle name>/cybersoc-precision
    kaggle kernels output <your Kaggle name>/cybersoc-precision -p kaggle/build/output

    python kaggle/build.py --user <your Kaggle name>              # the real run
    kaggle kernels push -p kaggle/build --accelerator NvidiaTeslaT4 --timeout 14400

Then copy the P*.jsonl files of the output folder to results/raw/. The kernel holds the code and the test alerts
inside one file, so it needs no access to our repository. kaggle/build/ is not in Git.

When the queue of Kaggle is too long, the same kernel runs on Google Colab, also on a T4:

    python kaggle/build.py --colab        # writes kaggle/build/cybersoc_precision.ipynb

Open it in Colab, choose the T4 GPU, run all the cells and keep the tab open. Each run downloads one zip file.
"""
from __future__ import annotations

import argparse
import base64
import io
import json
import zipfile
from pathlib import Path

from cybersoc.evaluation.raw import git_commit

ROOT = Path(__file__).resolve().parents[1]
FILES = ("src/cybersoc/__init__.py", "src/cybersoc/shared/*.py", "src/cybersoc/models/*.py",
         "src/cybersoc/evaluation/*.py", "src/cybersoc/llmops/*.py", "experiments/run_gpu.py",
         "data/alerts/test.jsonl", "data/alerts/test_labels.jsonl")
NAME = "cybersoc-precision"
COLAB_START = """import os, subprocess
card = subprocess.run(["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"], capture_output=True, text=True).stdout
assert "T4" in card, f"This needs a T4 GPU (Runtime, Change runtime type). Found: {card or 'no GPU'}"
os.makedirs("/content/results", exist_ok=True)
os.environ |= {"CYBERSOC_WORK": "/content/results", "CYBERSOC_CODE": "/content/cybersoc"}
print("GPU ready:", card.strip())"""
# One cell for each run, the 4-bit one first. The results are saved on the computer of the user after each cell.
COLAB_RUN = """os.environ["CYBERSOC_RUNS"] = "{id}"
!python /content/kernel.py
import shutil
from google.colab import files
files.download(shutil.make_archive("/content/cybersoc_{id}", "zip", "/content/results"))"""


def bundle() -> str:
    """The code and the test alerts as a zip file in text form. The labels are only used to score later."""
    memory = io.BytesIO()
    with zipfile.ZipFile(memory, "w", zipfile.ZIP_DEFLATED) as archive:
        for pattern in FILES:
            found = sorted(ROOT.glob(pattern))
            if not found:
                raise SystemExit(f"Missing: {pattern}")
            for path in found:
                archive.write(path, path.relative_to(ROOT).as_posix())
    return base64.b64encode(memory.getvalue()).decode()


def kernel_script(smoke: bool) -> str:
    script = (Path(__file__).parent / "kernel.py").read_text(encoding="utf-8")
    values = {"BUNDLE": bundle(), "COMMIT": git_commit(), "SMOKE": smoke}
    for key, value in values.items():
        line = f"{key} = None  # filled in by kaggle/build.py\n"
        if line not in script:
            raise SystemExit(f"kernel.py has no line for {key}")
        script = script.replace(line, f"{key} = {value!r}\n")
    return script


def build_colab(folder: Path) -> Path:
    cells = [COLAB_START, "%%writefile /content/kernel.py\n" + kernel_script(smoke=False),
             *(COLAB_RUN.replace("{id}", i) for i in ("P3", "P1", "P2"))]
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "cybersoc_precision.ipynb"
    path.write_text(json.dumps({
        "nbformat": 4, "nbformat_minor": 0,
        "metadata": {"accelerator": "GPU", "colab": {"gpuType": "T4"},
                     "kernelspec": {"name": "python3", "display_name": "Python 3"}},
        "cells": [{"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
                   "source": c.splitlines(keepends=True)} for c in cells]}, indent=1), encoding="utf-8")
    return path


def build(user: str, smoke: bool, folder: Path) -> None:
    script = kernel_script(smoke)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "kernel.py").write_text(script, encoding="utf-8", newline="\n")
    (folder / "kernel-metadata.json").write_text(json.dumps({
        "id": f"{user}/{NAME}", "title": NAME, "code_file": "kernel.py", "language": "python", "kernel_type": "script",
        "is_private": True, "enable_gpu": True, "enable_internet": True, "dataset_sources": [],
        "competition_sources": [], "kernel_sources": [], "model_sources": []}, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--user")
    parser.add_argument("--colab", action="store_true", help="a notebook for Google Colab instead")
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--out", type=Path, default=ROOT / "kaggle" / "build")
    args = parser.parse_args()
    if args.colab:
        print(f"Written to {build_colab(args.out)}")
        return
    if not args.user:
        parser.error("--user is needed for Kaggle")
    build(args.user, args.smoke, args.out)
    print(f"Written to {args.out}")


if __name__ == "__main__":
    main()
