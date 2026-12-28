from audit.merkle import leaf_hash, merkle_root
from audit.verification import compute_event_hash

_COMPARED = ("merkle_root", "last_event_hash", "first_seq", "last_seq")


def verify_anchors(receipts: list[dict], batches: list[dict], anchors: list[dict]) -> list[dict]:
    """Compare local data with on-chain anchors. The chain is the trust anchor:
    each anchored root is recomputed from the receipts themselves, so deleted
    batches, deleted newest receipts and wholesale rewrites are all caught."""
    findings: list[dict] = []
    local_batches = {b.get("batch_no"): b for b in batches}
    by_seq = {r.get("sequence_no"): r for r in receipts}

    for anchor in anchors:
        batch_no = anchor["batch_no"]

        batch = local_batches.get(batch_no)
        if batch is None:
            findings.append({"code": "ANCHORED_BATCH_MISSING_LOCALLY", "batch_no": batch_no})
        else:
            differing = [k for k in _COMPARED if batch.get(k) != anchor[k]]
            if differing:
                findings.append(
                    {
                        "code": "LOCAL_BATCH_DIFFERS_FROM_ANCHOR",
                        "batch_no": batch_no,
                        "fields": differing,
                    }
                )

        first, last = anchor["first_seq"], anchor["last_seq"]
        missing = [s for s in range(first, last + 1) if s not in by_seq]
        if missing:
            findings.append(
                {
                    "code": "ANCHORED_RECEIPTS_MISSING",
                    "batch_no": batch_no,
                    "missing_sequence_numbers": missing[:20],
                }
            )
            continue

        members = [by_seq[s] for s in range(first, last + 1)]
        root = merkle_root([leaf_hash(compute_event_hash(r)) for r in members]).hex()
        if root != anchor["merkle_root"]:
            findings.append({"code": "ANCHORED_ROOT_MISMATCH", "batch_no": batch_no})

    return findings


def unanchored_batches(batches: list[dict], anchors: list[dict]) -> list[int]:
    """Batches sealed locally but not yet on-chain. Pending, not tampering."""
    return sorted(b["batch_no"] for b in batches if b["batch_no"] > len(anchors))