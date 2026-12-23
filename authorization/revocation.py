from storage.factory import revocation_backend
from storage.memory import InMemoryRevocationStore


class RevocationList:
    """Revocation checks on top of a pluggable store. Revocation is permanent."""

    def __init__(self, store=None):
        self._store = store if store is not None else InMemoryRevocationStore()

    def revoke(self, delegation_id: str) -> None:
        self._store.revoke(delegation_id)

    def is_revoked(self, delegation_id: str) -> bool:
        return self._store.is_revoked(delegation_id)


revocation_list = RevocationList(store=revocation_backend())