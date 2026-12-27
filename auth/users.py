import re
from dataclasses import dataclass

import psycopg

from backend.app.core.config import settings

ROLES = ("viewer", "operator", "admin")
ROLE_RANK = {role: rank for rank, role in enumerate(ROLES)}
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")


@dataclass(frozen=True)
class User:
    username: str
    role: str
    password_hash: str
    disabled: bool = False


class InMemoryUserStore:
    """Used by tests and the memory storage backend."""

    def __init__(self):
        self._users: dict[str, User] = {}

    def put(self, user: User) -> None:
        self._users[user.username] = user

    def get(self, username: str) -> User | None:
        return self._users.get(username)


class PostgresUserStore:
    """Read-only for the API: accounts are managed with auth/create_user.py."""

    def __init__(self, dsn: str):
        self._dsn = dsn

    def get(self, username: str) -> User | None:
        with psycopg.connect(self._dsn, connect_timeout=5) as conn:
            row = conn.execute(
                "SELECT username, role, password_hash, disabled FROM users WHERE username = %s",
                (username,),
            ).fetchone()
        return User(*row) if row else None


def build_user_store():
    if settings.STORAGE_BACKEND.strip().lower() == "postgres":
        if not settings.DATABASE_URL:
            raise RuntimeError("DATABASE_URL is required when STORAGE_BACKEND=postgres")
        return PostgresUserStore(settings.DATABASE_URL)
    return InMemoryUserStore()


user_store = build_user_store()