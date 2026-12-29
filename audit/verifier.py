from audit.batches import verify_batch, verify_batch_sequence
from audit.coverage import verify_delegation_coverage
from audit.lifecycle import verify_lifecycle
from audit.memory import verify_memory_guard, verify_persistent_memory
from authorization.identity import key_registry
from audit.receipts import verify_chain


def verify_all(receipts: list[dict], batches: list[dict], now=None) -> list:
    findings = verify_chain(receipts)
    findings += verify_delegation_coverage(receipts)
    findings += verify_lifecycle(receipts, now=now)
    findings += verify_memory_guard(receipts)
    findings += verify_persistent_memory(receipts, key_registry)
    findings += verify_batch_sequence(batches)
    for batch in batches:
        findings += verify_batch(batch, receipts)
    return findings