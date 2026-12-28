#!/usr/bin/env python3
"""Check the relative links, images, anchors and repository paths of the report files. It does not use the network.

    python scripts/report/check_links.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FILES = ["README.md", "docs/STUDY_GUIDE.md"]
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
PATH = re.compile(r"`((?:src|scripts|data|docs|evaluation|results|experiments|prompts|tests|frontend|sandbox|kaggle)/[\w./-]+)`")


def anchor(title: str) -> str:
    return re.sub(r"[^\w\- ]", "", title.strip().lower()).replace(" ", "-")


def check(name: str) -> list[str]:
    file = ROOT / name
    text = re.sub(r"```.*?```", "", file.read_text(encoding="utf-8"), flags=re.S)
    anchors = {anchor(t) for t in re.findall(r"^#+ (.+)$", text, re.M)}
    bad = []
    for target in LINK.findall(text):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        path, _, part = target.partition("#")
        if path and not (file.parent / path).exists():
            bad.append(f"{name}: no file {target}")
        elif not path and part not in anchors:
            bad.append(f"{name}: no title #{part}")
    return bad + [f"{name}: no path {p}" for p in dict.fromkeys(PATH.findall(text)) if not (ROOT / p).exists()]


if __name__ == "__main__":
    errors = [e for name in FILES for e in check(name)]
    print("\n".join(errors) or "Every link and path exists.")
    sys.exit(bool(errors))
