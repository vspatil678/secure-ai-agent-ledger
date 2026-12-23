from backend.app.core.config import settings
from storage.memory import InMemoryChainStore, InMemoryRevocationStore, InMemorySeenStore


def _dsn() -> str | None:
    """Return the app DSN for the postgres backend, or None for in-memory."""
    backend = settings.STORAGE_BACKEND.strip().lower()
    if backend == "memory":
        return None
    if backend == "postgres":
        if not settings.DATABASE_URL:
            raise RuntimeError("DATABASE_URL is required when STORAGE_BACKEND=postgres")
        return settings.DATABASE_URL
    raise ValueError(f"Unsupported STORAGE_BACKEND: {settings.STORAGE_BACKEND}")


def receipt_backend():
    dsn = _dsn()
    if dsn is None:
        return InMemoryChainStore()
    from storage.postgres import new_receipt_store
    return new_receipt_store(dsn)


def batch_backend():
    dsn = _dsn()
    if dsn is None:
        return InMemoryChainStore()
    from storage.postgres import new_batch_store
    return new_batch_store(dsn)


def revocation_backend():
    dsn = _dsn()
    if dsn is None:
        return InMemoryRevocationStore()
    from storage.postgres import PostgresRevocationStore
    return PostgresRevocationStore(dsn)


def seen_requests_backend():
    dsn = _dsn()
    if dsn is None:
        return InMemorySeenStore()
    from storage.postgres import PostgresSeenStore
    return PostgresSeenStore(dsn)