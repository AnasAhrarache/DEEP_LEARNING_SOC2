#!/usr/bin/env python3
"""Verify that a branch only modifies paths it owns. Run before pushing."""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import PurePosixPath

# Ownership table from 0_FOUNDATION.md section 2
_FROZEN: list[str] = [
    "src/cybersoc/shared/",
    "tests/contract/",
    "data/samples/",
    "pyproject.toml",
    "CLAUDE.md",
    ".github/",
    ".gitignore",
    ".gitattributes",
    ".env.example",
    "docker-compose.yml",
    "README.md",
    "docs/CONTRACTS.md",
    "requirements/base.txt",
    "requirements/dev.txt",
    "scripts/shared/",
]

_PERSON_PATHS: dict[str, list[str]] = {
    "1": [
        "src/cybersoc/models/",
        "src/cybersoc/evaluation/",
        "src/cybersoc/llmops/",
        "experiments/",
        "kaggle/",
        "data/alerts/",
        "results/",
        "tests/models/",
        "scripts/models/",
        "requirements/models.txt",
        "requirements/models-gpu.txt",
        "docs/sections/01-models-evaluation.md",
        "docs/progress/person1.md",
    ],
    "2": [
        "src/cybersoc/graph/",
        "src/cybersoc/rag/",
        "src/cybersoc/agents/",
        "prompts/",
        "data/knowledge/",
        "evaluation/retrieval/",
        "tests/knowledge/",
        "scripts/knowledge/",
        "requirements/knowledge.txt",
        "docs/sections/02-knowledge-agents.md",
        "docs/progress/person2.md",
    ],
    "3": [
        "src/cybersoc/api/",
        "src/cybersoc/security/",
        "src/cybersoc/audit/",
        "src/cybersoc/sandbox/",
        "frontend/",
        "sandbox/",
        "evaluation/security/",
        "tests/platform/",
        "scripts/platform/",
        "requirements/platform.txt",
        "docker-compose.platform.yml",
        "docs/sections/03-platform-security.md",
        "docs/progress/person3.md",
    ],
}


def _owns(path: str, prefixes: list[str]) -> bool:
    p = PurePosixPath(path)
    for prefix in prefixes:
        if prefix.endswith("/"):
            if str(p).startswith(prefix) or p.parts[0] + "/" == prefix:
                return True
        else:
            if path == prefix:
                return True
    return False


def _changed_files(base: str = "origin/main") -> list[str]:
    result = subprocess.run(
        ["git", "diff", "--name-only", f"{base}...HEAD"],
        capture_output=True, text=True,
    )
    return [f for f in result.stdout.splitlines() if f]


def main() -> int:
    parser = argparse.ArgumentParser(description="Check branch ownership")
    parser.add_argument("--person", choices=["1", "2", "3"], required=True)
    parser.add_argument("--base", default="origin/main")
    args = parser.parse_args()

    allowed = _PERSON_PATHS[args.person]
    changed = _changed_files(args.base)

    if not changed:
        print("check_ownership: no changes relative to", args.base)
        return 0

    violations: list[str] = []
    for f in changed:
        if _owns(f, _FROZEN):
            violations.append(f"  {f}  (frozen — foundation only)")
            continue
        # Check if another person owns it
        for other_person, other_paths in _PERSON_PATHS.items():
            if other_person != args.person and _owns(f, other_paths):
                violations.append(f"  {f}  (belongs to person {other_person})")
                break

    if violations:
        print(f"check_ownership: FAILED for person {args.person}:")
        for v in violations:
            print(v)
        return 1

    print(f"check_ownership: OK — person {args.person}, {len(changed)} file(s) changed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
