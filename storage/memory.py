import copy
import threading
from typing import Callable
from datetime import datetime

class InMemoryChainStore:
    """Development/test store: per-workflow, ordered, append-only records."""

    def __init__(self):
        self._lock = threading.Lock()
        self._data: dict[str, list[dict]] = {}

    def append(self, workflow_id: str, build: Callable[[dict | None], dict | None]) -> dict | None:
        with self._lock:
            chain = self._data.setdefault(workflow_id, [])
            record = build(chain[-1] if chain else None)
            if record is None:
                return None
            chain.append(copy.deepcopy(record))
            return copy.deepcopy(record)

    def list_workflow(self, workflow_id: str) -> list[dict]:
        with self._lock:
            return copy.deepcopy(self._data.get(workflow_id, []))

    def workflow_activity(self, since):
        """(workflow_id, time of newest receipt) for workflows active since `since`."""
        with self._lock:
            found = []
            for workflow_id, chain in self._data.items():
                if not chain:
                    continue
                try:
                    last = datetime.fromisoformat(chain[-1]["timestamp_utc"])
                except (KeyError, ValueError, TypeError):
                    continue
                if last.tzinfo is not None and last >= since:
                    found.append((workflow_id, last))
            return found


class InMemoryRevocationStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._revoked: set[str] = set()

    def revoke(self, delegation_id: str) -> None:
        with self._lock:
            self._revoked.add(delegation_id)

    def is_revoked(self, delegation_id: str) -> bool:
        with self._lock:
            return delegation_id in self._revoked


class InMemorySeenStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._seen: set[tuple[str, str]] = set()

    def mark_seen(self, key: tuple[str, str]) -> bool:
        """Atomically record a request. Returns False if it was already used."""
        with self._lock:
            if key in self._seen:
                return False
            self._seen.add(key)
            return True