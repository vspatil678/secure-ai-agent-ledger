def verify_delegation_coverage(receipts: list[dict]) -> list[dict]:
    """Flag executed actions backed by delegations that were never (or differently) issued."""
    findings: list[dict] = []
    issued: dict[str, str] = {}

    for r in receipts:
        if r.get("event_type") != "delegation_issued":
            continue
        did = r.get("delegation_id")
        if did in issued:
            findings.append(
                {
                    "code": "DUPLICATE_DELEGATION_ISSUANCE",
                    "delegation_id": did,
                    "sequence_no": r.get("sequence_no"),
                }
            )
        else:
            issued[did] = r.get("delegation_hash")

    outcomes = {
        r.get("intent_event_id"): r for r in receipts if r.get("event_type") == "outcome"
    }

    for r in receipts:
        if r.get("event_type") != "intent":
            continue
        outcome = outcomes.get(r.get("event_id"))
        if outcome is not None and outcome.get("status") == "denied":
            continue  # a denial is its own evidence

        seq = r.get("sequence_no")
        ids = r.get("delegation_chain_ids", [])
        hashes = r.get("delegation_chain_hashes", [])
        if not ids or len(ids) != len(hashes):
            findings.append({"code": "DELEGATION_REFERENCE_MISSING", "sequence_no": seq})
            continue

        for did, digest in zip(ids, hashes):
            if did not in issued:
                findings.append(
                    {"code": "UNRECORDED_DELEGATION", "sequence_no": seq, "delegation_id": did}
                )
            elif issued[did] != digest:
                findings.append(
                    {"code": "DELEGATION_HASH_MISMATCH", "sequence_no": seq, "delegation_id": did}
                )

    return findings