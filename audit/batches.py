import threading
from datetime import datetime, timezone
from uuid import uuid4

from audit.merkle import inclusion_proof, leaf_hash, merkle_root, verify_inclusion
from audit.receipts import AUDIT_SIGNER_ID, AuditLog, audit_log, compute_event_hash
from authorization.crypto import canonical_bytes
from authorization.identity import key_registry

GENESIS_ROOT = "0" * 64


def _body(batch: dict) -> bytes:
    return canonical_bytes({k: v for k, v in batch.items() if k != "signature"})


class BatchStore:
    """Development-only, in-memory store of signed, chained Merkle batches."""

    def __init__(self, audit: AuditLog | None = None):
        self._audit = audit if audit is not None else audit_log
        self._lock = threading.Lock()
        self._batches: dict[str, list[dict]] = {}

    def seal(self, workflow_id: str) -> dict | None:
        """Seal all receipts not yet covered by a batch. Returns None if there are none."""
        with self._lock:
            receipts = self._audit.get_workflow(workflow_id)
            existing = self._batches.setdefault(workflow_id, [])
            last_sealed = existing[-1]["last_seq"] if existing else 0
            new = [r for r in receipts if r["sequence_no"] > last_sealed]
            if not new:
                return None

            leaves = [leaf_hash(r["event_hash"]) for r in new]
            batch = {
                "batch_id": str(uuid4()),
                "workflow_id": workflow_id,
                "batch_no": len(existing) + 1,
                "first_seq": new[0]["sequence_no"],
                "last_seq": new[-1]["sequence_no"],
                "leaf_count": len(new),
                "merkle_root": merkle_root(leaves).hex(),
                "last_event_hash": new[-1]["event_hash"],
                "previous_batch_root": existing[-1]["merkle_root"] if existing else GENESIS_ROOT,
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "signer_id": AUDIT_SIGNER_ID,
            }
            batch["signature"] = key_registry.sign(AUDIT_SIGNER_ID, _body(batch))
            existing.append(batch)
            return dict(batch)

    def get_batches(self, workflow_id: str) -> list[dict]:
        with self._lock:
            return [dict(b) for b in self._batches.get(workflow_id, [])]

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


def verify_receipt_proof(receipt: dict, proof: list[dict], merkle_root_hex: str) -> bool:
    """Check a receipt against an (ideally externally anchored) Merkle root."""
    try:
        leaf = leaf_hash(compute_event_hash(receipt))
        return verify_inclusion(leaf, proof, bytes.fromhex(merkle_root_hex))
    except (KeyError, ValueError, TypeError):
        return False


def verify_batch(batch: dict, receipts: list[dict]) -> list[dict]:
    batch_no = batch.get("batch_no")
    if batch.get("signer_id") != AUDIT_SIGNER_ID or not key_registry.verify(
        batch.get("signer_id", ""), _body(batch), batch.get("signature", "")
    ):
        return [{"code": "BATCH_SIGNATURE_INVALID", "batch_no": batch_no}]

    findings: list[dict] = []
    first, last = batch["first_seq"], batch["last_seq"]
    by_seq = {r.get("sequence_no"): r for r in receipts}

    missing = [s for s in range(first, last + 1) if s not in by_seq]
    if missing:
        return [
            {
                "code": "SEALED_RECEIPTS_MISSING",
                "batch_no": batch_no,
                "missing_sequence_numbers": missing[:20],
            }
        ]

    members = [by_seq[s] for s in range(first, last + 1)]
    root = merkle_root([leaf_hash(compute_event_hash(r)) for r in members]).hex()
    if root != batch["merkle_root"]:
        findings.append({"code": "MERKLE_ROOT_MISMATCH", "batch_no": batch_no})
    if by_seq[last].get("event_hash") != batch["last_event_hash"]:
        findings.append({"code": "BATCH_HEAD_MISMATCH", "batch_no": batch_no})
    return findings


def verify_batch_sequence(batches: list[dict]) -> list[dict]:
    findings: list[dict] = []
    for i, batch in enumerate(batches):
        expected_prev = batches[i - 1]["merkle_root"] if i else GENESIS_ROOT
        if batch.get("batch_no") != i + 1:
            findings.append({"code": "BATCH_SEQUENCE_GAP", "expected": i + 1,
                             "found": batch.get("batch_no")})
        if batch.get("previous_batch_root") != expected_prev:
            findings.append({"code": "BATCH_CHAIN_BROKEN", "batch_no": batch.get("batch_no")})
        if i and batch.get("first_seq") != batches[i - 1].get("last_seq", 0) + 1:
            findings.append({"code": "BATCH_RANGE_GAP", "batch_no": batch.get("batch_no")})
    return findings


batch_store = BatchStore()