import threading


class RevocationList:
    """Development-only, in-memory set of revoked delegation IDs."""

    def __init__(self):
        self._lock = threading.Lock()
        self._revoked: set[str] = set()

    def revoke(self, delegation_id: str) -> None:
        with self._lock:
            self._revoked.add(delegation_id)

    def is_revoked(self, delegation_id: str) -> bool:
        with self._lock:
            return delegation_id in self._revoked


revocation_list = RevocationList()