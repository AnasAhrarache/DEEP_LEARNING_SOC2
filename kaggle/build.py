"""Make the private Kaggle kernel for P1, P2 and P3 (FP16, INT8 and INT4 on one T4).

    python kaggle/build.py --user <your Kaggle name> --smoke      # 10-minute try, 3 alerts
    kaggle kernels push -p kaggle/build --accelerator NvidiaTeslaT4 --timeout 900
    kaggle kernels status <your Kaggle name>/cybersoc-precision
    kaggle kernels output <your Kaggle name>/cybersoc-precision -p kaggle/build/output

    python kaggle/build.py --user <your Kaggle name>              # the real run
    kaggle kernels push -p kaggle/build --accelerator NvidiaTeslaT4 --timeout 14400

Then copy the P*.jsonl files of the output folder to results/raw/. The kernel holds the code and the test alerts
inside one file, so it needs no access to our repository. kaggle/build/ is not in Git.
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


def build(user: str, smoke: bool, folder: Path) -> None:
    script = (Path(__file__).parent / "kernel.py").read_text(encoding="utf-8")
    values = {"BUNDLE": bundle(), "COMMIT": git_commit(), "SMOKE": smoke}
    for key, value in values.items():
        line = f"{key} = None  # filled in by kaggle/build.py\n"
        if line not in script:
            raise SystemExit(f"kernel.py has no line for {key}")
        script = script.replace(line, f"{key} = {value!r}\n")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "kernel.py").write_text(script, encoding="utf-8", newline="\n")
    (folder / "kernel-metadata.json").write_text(json.dumps({
        "id": f"{user}/{NAME}", "title": NAME, "code_file": "kernel.py", "language": "python", "kernel_type": "script",
        "is_private": True, "enable_gpu": True, "enable_internet": True, "dataset_sources": [],
        "competition_sources": [], "kernel_sources": [], "model_sources": []}, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--user", required=True)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--out", type=Path, default=ROOT / "kaggle" / "build")
    args = parser.parse_args()
    build(args.user, args.smoke, args.out)
    print(f"Written to {args.out}")


if __name__ == "__main__":
    main()
