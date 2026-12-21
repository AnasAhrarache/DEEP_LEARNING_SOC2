#!/usr/bin/env python3
"""Scan staged and modified files for potential secrets before a push."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

# Patterns that suggest a secret
_PATTERNS = [
    (re.compile(r"(?i)(password|passwd|secret|api_key|apikey|token|private_key)\s*=\s*['\"][^'\"]{6,}['\"]"),
     "hardcoded credential"),
    (re.compile(r"(?i)sk-[A-Za-z0-9]{20,}"), "OpenAI-style API key"),
    (re.compile(r"(?i)ghp_[A-Za-z0-9]{30,}"), "GitHub personal access token"),
    (re.compile(r"(?i)-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "private key"),
    (re.compile(r"(?i)neo4j_password\s*=\s*['\"][^'\"]{3,}['\"]"), "Neo4j password"),
]

# Files that must never be committed
_FORBIDDEN_FILES = {".env", "*.pem", "*.key", "id_rsa", "id_ed25519"}


def _get_changed_files() -> list[Path]:
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        capture_output=True, text=True,
    )
    result2 = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACM"],
        capture_output=True, text=True,
    )
    paths = set(result.stdout.splitlines() + result2.stdout.splitlines())
    return [Path(p) for p in paths if p]


def _check_file(path: Path) -> list[str]:
    issues: list[str] = []
    name = path.name
    for pattern in _FORBIDDEN_FILES:
        if pattern.startswith("*"):
            if name.endswith(pattern[1:]):
                issues.append(f"Forbidden file type: {path}")
        elif name == pattern:
            issues.append(f"Forbidden file: {path}")

    if not path.exists() or not path.is_file():
        return issues

    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return issues

    for lineno, line in enumerate(text.splitlines(), 1):
        for pattern, label in _PATTERNS:
            if pattern.search(line):
                issues.append(f"{path}:{lineno}: {label} detected")
    return issues


def main() -> int:
    files = _get_changed_files()
    if not files:
        print("check_secrets: no changed files.")
        return 0

    all_issues: list[str] = []
    for f in files:
        all_issues.extend(_check_file(f))

    if all_issues:
        print("check_secrets: FAILED — potential secrets found:")
        for issue in all_issues:
            print(f"  {issue}")
        return 1

    print(f"check_secrets: OK ({len(files)} files checked)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
