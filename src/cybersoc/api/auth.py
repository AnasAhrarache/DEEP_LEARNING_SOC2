"""Local accounts, hashed passwords and expiring sessions."""
from __future__ import annotations

import hashlib
import secrets
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Literal

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from pydantic import BaseModel

from .database import Database, now

Role = Literal["analyst", "approver"]
COOKIE = "cybersoc_session"
_MAX_FAILURES, _WINDOW_S = 5, 300


class User(BaseModel):
    username: str
    role: Role


class TooManyAttempts(Exception):
    pass


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class AuthService:
    def __init__(self, db: Database, session_hours: float) -> None:
        self._db = db
        self._session = timedelta(hours=session_hours)
        self._hasher = PasswordHasher()
        self._dummy = self._hasher.hash(secrets.token_hex(16))
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def set_user(self, username: str, password: str, role: Role) -> None:
        """Create an account, or replace its password and close its sessions."""
        with self._db.connect() as db:
            db.execute("DELETE FROM sessions WHERE username = ?", (username,))
            db.execute("INSERT INTO users VALUES (?, ?, ?) ON CONFLICT (username) DO UPDATE SET "
                       "password_hash = excluded.password_hash, role = excluded.role",
                       (username, self._hasher.hash(password), role))

    def login(self, username: str, password: str) -> tuple[str, User] | None:
        key = username.casefold()
        with self._lock:
            recent = [t for t in self._failures.get(key, []) if time.monotonic() - t < _WINDOW_S]
            self._failures[key] = recent
            if len(recent) >= _MAX_FAILURES:
                raise TooManyAttempts
        with self._db.connect() as db:
            row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        try:  # an unknown name costs the same time as a wrong password
            self._hasher.verify(row["password_hash"] if row else self._dummy, password)
            ok = row is not None
        except (VerificationError, InvalidHashError):
            ok = False
        with self._lock:
            if not ok:
                self._failures[key].append(time.monotonic())
                return None
            self._failures.pop(key, None)
        token = secrets.token_urlsafe(32)
        with self._db.connect() as db:
            db.execute("DELETE FROM sessions WHERE expires_at < ?", (now(),))
            db.execute("INSERT INTO sessions VALUES (?, ?, ?)",
                       (_token_hash(token), username, (datetime.now(tz=UTC) + self._session).isoformat()))
        return token, User(username=row["username"], role=row["role"])

    def user_for(self, token: str | None) -> User | None:
        if not token:
            return None
        with self._db.connect() as db:
            row = db.execute("SELECT u.username, u.role FROM sessions s JOIN users u USING (username) "
                             "WHERE s.token_hash = ? AND s.expires_at > ?",
                             (_token_hash(token), now())).fetchone()
        return User(**dict(row)) if row else None

    def logout(self, token: str | None) -> None:
        if token:
            with self._db.connect() as db:
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
