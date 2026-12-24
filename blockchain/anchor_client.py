import threading
from functools import lru_cache
from typing import Protocol
from uuid import uuid4

from backend.app.core.config import settings

GENESIS_ROOT = "0" * 64


class AnchorError(Exception):
    """Raised when an anchor cannot be written or read."""


class AnchorClient(Protocol):
    def anchor_count(self, workflow_id: str) -> int: ...
    def get_anchor(self, workflow_id: str, batch_no: int) -> dict: ...
    def anchor_batch(self, batch: dict) -> str: ...


class InMemoryAnchorClient:
    """Test double that enforces the same rules as the AuditAnchor contract."""

    def __init__(self):
        self._lock = threading.Lock()
        self._anchors: dict[str, list[dict]] = {}

    def anchor_count(self, workflow_id: str) -> int:
        with self._lock:
            return len(self._anchors.get(workflow_id, []))

    def get_anchor(self, workflow_id: str, batch_no: int) -> dict:
        with self._lock:
            items = self._anchors.get(workflow_id, [])
            if not 1 <= batch_no <= len(items):
                raise AnchorError("unknown batch")
            return dict(items[batch_no - 1])

    def anchor_batch(self, batch: dict) -> str:
        with self._lock:
            items = self._anchors.setdefault(batch["workflow_id"], [])
            if batch["merkle_root"] == GENESIS_ROOT:
                raise AnchorError("zero root")
            if batch["first_seq"] == 0 or batch["last_seq"] < batch["first_seq"]:
                raise AnchorError("invalid range")
            if batch["batch_no"] != len(items) + 1:
                raise AnchorError("wrong batch number")
            if items:
                prev = items[-1]
                if batch["first_seq"] != prev["last_seq"] + 1:
                    raise AnchorError("non-contiguous range")
                if batch["previous_batch_root"] != prev["merkle_root"]:
                    raise AnchorError("previous root mismatch")
            else:
                if batch["first_seq"] != 1:
                    raise AnchorError("non-contiguous range")
                if batch["previous_batch_root"] != GENESIS_ROOT:
                    raise AnchorError("previous root mismatch")
            items.append(
                {
                    "merkle_root": batch["merkle_root"],
                    "last_event_hash": batch["last_event_hash"],
                    "first_seq": batch["first_seq"],
                    "last_seq": batch["last_seq"],
                    "anchored_at": 0,
                }
            )
            return "mem-" + uuid4().hex


@lru_cache(maxsize=1)
def get_anchor_client():
    """Return the configured client, or None when anchoring is disabled."""
    backend = settings.ANCHOR_BACKEND.strip().lower()
    if backend == "none":
        return None
    if backend == "besu":
        missing = [
            name
            for name in ("BESU_RPC_URL", "ANCHOR_PRIVATE_KEY", "ANCHOR_CONTRACT_ADDRESS")
            if not getattr(settings, name)
        ]
        if missing:
            raise RuntimeError(f"Missing settings for ANCHOR_BACKEND=besu: {missing}")
        from blockchain.besu_client import BesuAnchorClient

        return BesuAnchorClient(
            settings.BESU_RPC_URL,
            settings.ANCHOR_PRIVATE_KEY,
            settings.ANCHOR_CONTRACT_ADDRESS,
        )
    raise ValueError(f"Unsupported ANCHOR_BACKEND: {settings.ANCHOR_BACKEND}")