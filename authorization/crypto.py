import hashlib
import json


def canonical_bytes(data: dict) -> bytes:
    """Deterministic JSON encoding so the same data always hashes and signs identically."""
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def record_hash(record: dict) -> str:
    """SHA-256 over the canonical encoding of a full (signed) record."""
    return sha256_hex(canonical_bytes(record))