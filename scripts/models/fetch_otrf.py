"""Step "ingest" of the alert dataset: download OTRF Security-Datasets recordings (MIT) at a fixed commit.

Raw files stay outside Git, in ~/cybersoc-data/otrf by default. Hashes are saved in data/alerts/otrf_manifest.json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = "OTRF/Security-Datasets"
COMMIT = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
RAW_DIR = Path.home() / "cybersoc-data" / "otrf"
MANIFEST = Path("data/alerts/otrf_manifest.json")
TACTICS = ("credential_access", "defense_evasion", "execution", "lateral_movement", "persistence",
           "privilege_escalation", "collection", "discovery")
MAX_BYTES = 750_000


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "cybersoc-dataset"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read()
        except OSError:
            if attempt == 3:
                raise
    raise AssertionError("unreachable")


def wanted_paths() -> list[str]:
    tree = json.loads(_get(f"https://api.github.com/repos/{REPO}/git/trees/{COMMIT}?recursive=1"))["tree"]
    paths = ["LICENSE"]
    for entry in tree:
        path = entry["path"]
        if path.startswith("datasets/atomic/_metadata/") and path.endswith(".yaml"):
            paths.append(path)
        parts = path.split("/")
        if (path.startswith("datasets/atomic/windows/") and path.endswith(".zip") and parts[4] == "host"
                and parts[3] in TACTICS and entry["size"] <= MAX_BYTES):
            paths.append(path)
    return paths


def fetch(path: str, out: Path) -> tuple[str, str]:
    target = out / path
    if not target.exists():
        data = _get(f"https://raw.githubusercontent.com/{REPO}/{COMMIT}/{path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return path, hashlib.sha256(target.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=RAW_DIR)
    args = parser.parse_args()
    known = json.loads(MANIFEST.read_text())["files"] if MANIFEST.exists() else None
    paths = sorted(known) if known else wanted_paths()
    with ThreadPoolExecutor(8) as pool:
        files = dict(pool.map(lambda p: fetch(p, args.out), paths))
    if known:
        changed = [p for p in files if files[p] != known[p]]
        if changed:
            raise SystemExit(f"Hash mismatch, delete these files and run again: {changed}")
    else:
        MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        MANIFEST.write_text(json.dumps({"repo": REPO, "commit": COMMIT, "licence": "MIT", "files": files},
                                       indent=1, sort_keys=True) + "\n")
    size = sum((args.out / p).stat().st_size for p in files) / 1e6
    print(f"{len(files)} files, {size:.1f} MB, in {args.out}")


if __name__ == "__main__":
    main()
