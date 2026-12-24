"""Check the audit chain. Exit code 0: intact, 1: tampering detected, 2: no log.

    python -m cybersoc.audit.verify [--database PATH] [--expected-head HASH]

Save the printed head somewhere else (paper, another machine) and pass it later with
--expected-head: that also detects a complete rewrite of the database.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cybersoc.shared.factory import Settings

from .sink import SqliteAuditSink


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify the audit log")
    parser.add_argument("--database", default=None)
    parser.add_argument("--expected-head", default=None)
    args = parser.parse_args(argv)
    path = args.database or Settings().database_path
    if not Path(path).is_file():
        print(f"No audit log at {path}")
        return 2
    result = SqliteAuditSink(path).verify(args.expected_head)
    print(f"{'OK' if result['valid'] else 'TAMPERED'}: {result['entries']} entries, head {result['head']}")
    for problem in result["problems"]:
        print(f"  {problem}")
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
