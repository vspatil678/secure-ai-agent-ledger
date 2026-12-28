from datetime import datetime, timezone
from uuid import uuid4

from authorization.crypto import canonical_bytes
from authorization.identity import key_registry
from audit.verification import (
    AUDIT_SIGNER_ID,
    GENESIS_HASH,
    compute_event_hash,
    verify_chain as verify_receipt_chain,
)
from storage.factory import receipt_backend
from storage.memory import InMemoryChainStore

key_registry.register(AUDIT_SIGNER_ID)

_SIGN_EXCLUDED = {"signature"}


def _body(receipt: dict, excluded: set) -> dict:
    return {k: v for k, v in receipt.items() if k not in excluded}


class AuditLog:
    """Per-workflow hash chain of signed receipts, on top of a pluggable store."""

    def __init__(self, store=None, witness=None):
        self._store = store if store is not None else InMemoryChainStore()
        self._witness = witness

    def workflow_activity(self, since) -> list:
        return self._store.workflow_activity(since)

    def append(self, workflow_id: str, event_type: str, fields: dict) -> dict:
        if "checkpoint_version" in fields:
            raise ValueError("checkpoint_version is reserved")

        def build(last: dict | None) -> dict:
            if last is not None and last.get("checkpoint_version") == 1 and self._witness is None:
                raise RuntimeError("Checkpointed workflow requires its witness")
            receipt = {
                **fields,
                "event_id": str(uuid4()),
                "workflow_id": workflow_id,
                "sequence_no": (last["sequence_no"] if last else 0) + 1,
                "event_type": event_type,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "previous_hash": last["event_hash"] if last else GENESIS_HASH,
                "signer_id": AUDIT_SIGNER_ID,
            }
            if self._witness is not None and (last is None or last.get("checkpoint_version") == 1):
                receipt["checkpoint_version"] = 1
            receipt["event_hash"] = compute_event_hash(receipt)
            receipt["signature"] = key_registry.sign(
                AUDIT_SIGNER_ID, canonical_bytes(_body(receipt, _SIGN_EXCLUDED))
            )
            return receipt

        receipt = self._store.append(workflow_id, build)
        if self._witness is not None and receipt.get("checkpoint_version") == 1:
            self._witness.record(receipt)
        return receipt

    def get_workflow(self, workflow_id: str) -> list[dict]:
        return self._store.list_workflow(workflow_id)


def verify_chain(receipts: list[dict]) -> list[dict]:
    """Return a list of findings. An empty list means no problems were detected."""
    return verify_receipt_chain(receipts, key_registry)


def _configured_witness():
    from backend.app.core.config import settings
    from observation.client import CheckpointClient

    values = (settings.CHECKPOINT_URL, settings.CHECKPOINT_WRITE_TOKEN, settings.CHECKPOINT_PUBLIC_KEY)
    if not any(values):
        return None
    return CheckpointClient(*values)


audit_log = AuditLog(store=receipt_backend(), witness=_configured_witness())