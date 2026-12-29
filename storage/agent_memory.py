from copy import deepcopy
from threading import Lock
from typing import Protocol

from psycopg.types.json import Jsonb

from storage.postgres import _connect


class MemoryStore(Protocol):
    def insert(self, entry: dict) -> None: ...
    def get(self, memory_id: str) -> dict | None: ...
    def list_entries(self, owner: str | None, limit: int) -> list[dict]: ...


class InMemoryAgentMemoryStore:
    def __init__(self):
        self._entries: dict[str, dict] = {}
        self._lock = Lock()

    def insert(self, entry: dict) -> None:
        with self._lock:
            if entry["memory_id"] in self._entries:
                raise ValueError("Duplicate memory ID")
            self._entries[entry["memory_id"]] = deepcopy(entry)

    def get(self, memory_id: str) -> dict | None:
        with self._lock:
            return deepcopy(self._entries.get(memory_id))

    def list_entries(self, owner: str | None, limit: int) -> list[dict]:
        with self._lock:
            entries = [e for e in self._entries.values() if owner is None or e["owner"] == owner]
            return deepcopy(sorted(entries, key=lambda e: e["created_at"], reverse=True)[:limit])


class PostgresAgentMemoryStore:
    def __init__(self, dsn: str):
        self._dsn = dsn

    def insert(self, entry: dict) -> None:
        with _connect(self._dsn) as conn:
            conn.execute(
                "INSERT INTO agent_memories (memory_id, owner, record) VALUES (%s, %s, %s)",
                (entry["memory_id"], entry["owner"], Jsonb(entry)),
            )

    def get(self, memory_id: str) -> dict | None:
        with _connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT record FROM agent_memories WHERE memory_id = %s", (memory_id,),
            ).fetchone()
        return row[0] if row else None

    def list_entries(self, owner: str | None, limit: int) -> list[dict]:
        with _connect(self._dsn) as conn:
            rows = conn.execute(
                "SELECT record FROM agent_memories WHERE (%s::text IS NULL OR owner = %s) "
                "ORDER BY created_at DESC, memory_id LIMIT %s",
                (owner, owner, limit),
            ).fetchall()
        return [row[0] for row in rows]
