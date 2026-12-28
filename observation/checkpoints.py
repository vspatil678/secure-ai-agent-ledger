from audit.verification import compute_event_hash
from authorization.crypto import canonical_bytes


def valid_gateway_receipt(receipt: dict, verifier) -> bool:
    return (
        isinstance(receipt.get("workflow_id"), str)
        and bool(receipt["workflow_id"])
        and type(receipt.get("sequence_no")) is int
        and 0 < receipt["sequence_no"] <= 5000
        and receipt.get("signer_id") == "gateway"
        and receipt.get("checkpoint_version") == 1
        and receipt.get("event_hash") == compute_event_hash(receipt)
        and verifier.verify(
            "gateway",
            canonical_bytes({k: v for k, v in receipt.items() if k != "signature"}),
            receipt.get("signature", ""),
        )
    )


def reconcile_checkpoints(workflow_id: str, receipts: list[dict], checkpoints: list[dict], verifier) -> list[dict]:
    findings = []
    by_sequence = {receipt.get("sequence_no"): receipt for receipt in receipts}
    seen = set()
    for checkpoint in checkpoints:
        if not verifier.verify(checkpoint):
            findings.append({"code": "CHECKPOINT_SIGNATURE_INVALID"})
            continue
        seq = checkpoint.get("sequence_no")
        if (
            checkpoint.get("phase") != "receipt_checkpoint"
            or checkpoint.get("workflow_id") != workflow_id
            or type(seq) is not int or seq < 1 or seq in seen
            or not isinstance(checkpoint.get("event_hash"), str)
        ):
            findings.append({"code": "CHECKPOINT_INVALID"})
            continue
        seen.add(seq)
        receipt = by_sequence.get(seq)
        if receipt is None:
            findings.append({"code": "CHECKPOINTED_RECEIPT_MISSING", "sequence_no": seq})
        elif receipt.get("event_hash") != checkpoint["event_hash"]:
            findings.append({"code": "CHECKPOINT_RECEIPT_MISMATCH", "sequence_no": seq})
    for receipt in receipts:
        if receipt.get("checkpoint_version") == 1 and receipt.get("sequence_no") not in seen:
            findings.append({"code": "RECEIPT_CHECKPOINT_MISSING", "sequence_no": receipt.get("sequence_no")})
    return findings
