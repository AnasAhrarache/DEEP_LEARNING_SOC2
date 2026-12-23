"""Build the integrity manifest of a reviewed knowledge file (JSON lines of RetrievedItem).

    python -m cybersoc.security.manifest data/samples/knowledge.jsonl var/manifest.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from cybersoc.shared.contracts import RetrievedItem

from .guard import item_hash


def build_manifest(source: Path) -> dict[str, list[str]]:
    manifest: dict[str, list[str]] = {}
    for line in source.read_text(encoding="utf-8").splitlines():
        if line.strip():
            item = RetrievedItem.model_validate_json(line)
            manifest.setdefault(item.id, []).append(item_hash(item))
    return manifest


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    result = build_manifest(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(result, indent=1, sort_keys=True), encoding="utf-8")
    print(f"{len(result)} items written to {sys.argv[2]}")
