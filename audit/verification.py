from typing import Protocol

from audit.merkle import leaf_hash, merkle_root, verify_inclusion
from authorization.crypto import canonical_bytes, sha256_hex

AUDIT_SIGNER_ID = "gateway"
GENESIS_HASH = "0" * 64
GENESIS_ROOT = "0" * 64


class SignatureVerifier(Protocol):
    def verify(self, agent_id: str, message: bytes, signature_b64: str) -> bool: ...


def compute_event_hash(receipt: dict) -> str:
    return sha256_hex(canonical_bytes({
        key: value for key, value in receipt.items()
        if key not in {"event_hash", "signature"}
    }))


def verify_chain(receipts: list[dict], verifier: SignatureVerifier) -> list[dict]:
    findings: list[dict] = []
    expected_seq = 1
    prev_hash = GENESIS_HASH

    for r in sorted(receipts, key=lambda x: x.get("sequence_no", 0)):
        seq = r.get("sequence_no", 0)
        if seq != expected_seq:
            findings.append({"code": "SEQUENCE_GAP", "expected": expected_seq, "found": seq})
        if r.get("signer_id") != AUDIT_SIGNER_ID:
            findings.append({"code": "UNTRUSTED_SIGNER", "sequence_no": seq})
        if compute_event_hash(r) != r.get("event_hash"):
            findings.append({"code": "HASH_MISMATCH", "sequence_no": seq})
        if not verifier.verify(
            r.get("signer_id", ""),
            canonical_bytes({k: v for k, v in r.items() if k != "signature"}),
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
            findings.append({"code": "INTENT_WITHOUT_OUTCOME", "sequence_no": r.get("sequence_no")})
    return findings


def verify_receipt_proof(receipt: dict, proof: list[dict], merkle_root_hex: str) -> bool:
    try:
        return verify_inclusion(
            leaf_hash(compute_event_hash(receipt)), proof, bytes.fromhex(merkle_root_hex)
        )
    except (KeyError, ValueError, TypeError):
        return False


def verify_batch(batch: dict, receipts: list[dict], verifier: SignatureVerifier) -> list[dict]:
    batch_no = batch.get("batch_no")
    body = canonical_bytes({k: v for k, v in batch.items() if k != "signature"})
    if batch.get("signer_id") != AUDIT_SIGNER_ID or not verifier.verify(
        batch.get("signer_id", ""), body, batch.get("signature", "")
    ):
        return [{"code": "BATCH_SIGNATURE_INVALID", "batch_no": batch_no}]

    findings: list[dict] = []
    first, last = batch["first_seq"], batch["last_seq"]
    by_seq = {r.get("sequence_no"): r for r in receipts}
    missing = [s for s in range(first, last + 1) if s not in by_seq]
    if missing:
        return [{
            "code": "SEALED_RECEIPTS_MISSING", "batch_no": batch_no,
            "missing_sequence_numbers": missing[:20],
        }]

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
