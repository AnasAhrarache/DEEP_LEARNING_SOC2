"""Create the two demo accounts with random passwords.

    python -m cybersoc.api.create_users

The passwords are shown once and written to demo_accounts.json next to the database (in var/, which
Git ignores). Running it again replaces the passwords.
"""
from __future__ import annotations

import json
import secrets
from pathlib import Path

from cybersoc.shared.factory import Settings

from .auth import AuthService
from .config import PlatformSettings
from .database import Database


def create_demo_users(database_path: str) -> dict[str, str]:
    auth = AuthService(Database(database_path), PlatformSettings().session_hours)
    accounts = {role: secrets.token_urlsafe(12) for role in ("analyst", "approver")}
    for role, password in accounts.items():
        auth.set_user(role, password, role)  # type: ignore[arg-type]
    target = Path(database_path).parent / "demo_accounts.json"
    target.write_text(json.dumps(accounts, indent=2), encoding="utf-8")
    print(f"Demo accounts (also saved in {target}):")
    for name, password in accounts.items():
        print(f"  {name:9} {password}")
    return accounts


if __name__ == "__main__":
    create_demo_users(Settings().database_path)
