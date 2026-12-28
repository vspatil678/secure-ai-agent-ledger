from datetime import datetime, timezone
from uuid import uuid4

from authorization.crypto import canonical_bytes, sha256_hex
from authorization.identity import key_registry
from storage.factory import receipt_backend
from storage.memory import InMemoryChainStore

AUDIT_SIGNER_ID = "gateway"
GENESIS_HASH = "0" * 64

key_registry.register(AUDIT_SIGNER_ID)

_HASH_EXCLUDED = {"event_hash", "signature"}
_SIGN_EXCLUDED = {"signature"}


def _body(receipt: dict, excluded: set) -> dict:
    return {k: v for k, v in receipt.items() if k not in excluded}


def compute_event_hash(receipt: dict) -> str:
    return sha256_hex(canonical_bytes(_body(receipt, _HASH_EXCLUDED)))


class AuditLog:
    """Per-workflow hash chain of signed receipts, on top of a pluggable store."""

    def __init__(self, store=None):
        self._store = store if store is not None else InMemoryChainStore()

    def workflow_activity(self, since) -> list:
        return self._store.workflow_activity(since)

    def append(self, workflow_id: str, event_type: str, fields: dict) -> dict:
        def build(last: dict | None) -> dict:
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
            receipt["event_hash"] = compute_event_hash(receipt)
            receipt["signature"] = key_registry.sign(
                AUDIT_SIGNER_ID, canonical_bytes(_body(receipt, _SIGN_EXCLUDED))
            )
            return receipt

        return self._store.append(workflow_id, build)

    def get_workflow(self, workflow_id: str) -> list[dict]:
        return self._store.list_workflow(workflow_id)


def verify_chain(receipts: list[dict]) -> list[dict]:
    """Return a list of findings. An empty list means no problems were detected."""
    findings: list[dict] = []
    expected_seq = 1
    prev_hash = GENESIS_HASH

    for r in sorted(receipts, key=lambda x: x.get("sequence_no", 0)):
        seq = r.get("sequence_no", 0)
        if seq != expected_seq:
            findings.append(
                {"code": "SEQUENCE_GAP", "expected": expected_seq, "found": seq}
            )
        if r.get("signer_id") != AUDIT_SIGNER_ID:
            findings.append({"code": "UNTRUSTED_SIGNER", "sequence_no": seq})
        if compute_event_hash(r) != r.get("event_hash"):
            findings.append({"code": "HASH_MISMATCH", "sequence_no": seq})
        if not key_registry.verify(
            r.get("signer_id", ""),
            canonical_bytes(_body(r, _SIGN_EXCLUDED)),
            r.get("signature", ""),
        ):
            findings.append({"code": "SIGNATURE_INVALID", "sequence_no": seq})
        if r.get("previous_hash") != prev_hash:
            findings.append({"code": "CHAIN_BROKEN", "sequence_no": seq})

        prev_hash = r.get("event_hash")
        expected_seq = seq + 1

    finished = {
        r.get("intent_event_id") for r in receipts if r.get("event_type") == "outcome"
    }
    for r in receipts:
        if r.get("event_type") == "intent" and r.get("event_id") not in finished:
            findings.append(
                {"code": "INTENT_WITHOUT_OUTCOME", "sequence_no": r.get("sequence_no")}
            )

    return findings


audit_log = AuditLog(store=receipt_backend())