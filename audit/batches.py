from storage.factory import batch_backend
from datetime import datetime, timezone
from uuid import uuid4

from audit.merkle import inclusion_proof, leaf_hash, merkle_root
from audit.receipts import AUDIT_SIGNER_ID, AuditLog, audit_log, compute_event_hash
from audit.verification import (
    GENESIS_ROOT,
    verify_batch as verify_signed_batch,
    verify_batch_sequence,
    verify_receipt_proof,
)
from authorization.crypto import canonical_bytes
from authorization.identity import key_registry

def _body(batch: dict) -> bytes:
    return canonical_bytes({k: v for k, v in batch.items() if k != "signature"})


class BatchStore:
    """Signed, chained Merkle batches on top of a pluggable store."""

    def __init__(self, audit: AuditLog | None = None, store=None):
        self._audit = audit if audit is not None else audit_log
        self._store = store if store is not None else batch_backend()

    def seal(self, workflow_id: str) -> dict | None:
        """Seal all receipts not yet covered by a batch. Returns None if there are none."""

        def build(last: dict | None) -> dict | None:
            last_sealed = last["last_seq"] if last else 0
            new = [
                r for r in self._audit.get_workflow(workflow_id)
                if r["sequence_no"] > last_sealed
            ]
            if not new:
                return None

            leaves = [leaf_hash(r["event_hash"]) for r in new]
            batch = {
                "batch_id": str(uuid4()),
                "workflow_id": workflow_id,
                "batch_no": (last["batch_no"] if last else 0) + 1,
                "first_seq": new[0]["sequence_no"],
                "last_seq": new[-1]["sequence_no"],
                "leaf_count": len(new),
                "merkle_root": merkle_root(leaves).hex(),
                "last_event_hash": new[-1]["event_hash"],
                "previous_batch_root": last["merkle_root"] if last else GENESIS_ROOT,
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "signer_id": AUDIT_SIGNER_ID,
            }
            batch["signature"] = key_registry.sign(AUDIT_SIGNER_ID, _body(batch))
            return batch

        return self._store.append(workflow_id, build)

    def get_batches(self, workflow_id: str) -> list[dict]:
        return self._store.list_workflow(workflow_id)

    def prove(self, workflow_id: str, sequence_no: int) -> dict | None:
        """Inclusion proof for one receipt, or None if it is not covered by a batch."""
        receipts = self._audit.get_workflow(workflow_id)
        for batch in self.get_batches(workflow_id):
            first, last = batch["first_seq"], batch["last_seq"]
            if not first <= sequence_no <= last:
                continue
            members = [r for r in receipts if first <= r["sequence_no"] <= last]
            if len(members) != batch["leaf_count"]:
                return None
            leaves = [leaf_hash(compute_event_hash(r)) for r in members]
            index = sequence_no - first
            proof = inclusion_proof(leaves, index)
            return {
                "batch": batch,
                "receipt": members[index],
                "proof": proof,
                "verified": verify_receipt_proof(members[index], proof, batch["merkle_root"]),
            }
        return None


def verify_batch(batch: dict, receipts: list[dict]) -> list[dict]:
    return verify_signed_batch(batch, receipts, key_registry)


batch_store = BatchStore()