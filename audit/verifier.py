from audit.batches import verify_batch, verify_batch_sequence
from audit.coverage import verify_delegation_coverage
from audit.receipts import verify_chain


def verify_all(receipts: list[dict], batches: list[dict]) -> list[dict]:
    findings = verify_chain(receipts)
    findings += verify_delegation_coverage(receipts)
    findings += verify_batch_sequence(batches)
    for batch in batches:
        findings += verify_batch(batch, receipts)
    return findings