def anchor_pending(client, workflow_id: str, batches: list[dict]) -> list[str]:
    """Anchor every local batch the chain doesn't have yet, in order. Idempotent."""
    anchored = client.anchor_count(workflow_id)
    tx_hashes: list[str] = []
    for batch in sorted(batches, key=lambda b: b["batch_no"]):
        if batch["batch_no"] <= anchored:
            continue
        tx_hashes.append(client.anchor_batch(batch))
    return tx_hashes


def anchor_workflow_safely(client, workflow_id: str, batches: list[dict]) -> dict:
    """Never raises: a chain outage must not fail a completed workflow."""
    if client is None:
        return {"status": "disabled", "tx_hashes": []}
    try:
        return {"status": "anchored", "tx_hashes": anchor_pending(client, workflow_id, batches)}
    except Exception:
        return {"status": "pending", "tx_hashes": []}


def fetch_anchors(client, workflow_id: str) -> list[dict]:
    count = client.anchor_count(workflow_id)
    return [
        {**client.get_anchor(workflow_id, n), "batch_no": n} for n in range(1, count + 1)
    ]