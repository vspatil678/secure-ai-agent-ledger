MEMORY_FINDINGS = {
    "MEMORY_INVALID_CONTENT",
    "MEMORY_INTEGRITY_MISMATCH",
    "MEMORY_PROVENANCE_INVALID",
    "MEMORY_INSTRUCTION_SUSPECTED",
    "MEMORY_SCAN_LIMIT_EXCEEDED",
}


def verify_memory_guard(receipts: list[dict]) -> list[dict]:
    findings = []
    for receipt in receipts:
        if receipt.get("event_type") == "memory_guard_blocked":
            reason = receipt.get("reason_code")
            findings.append({
                "code": reason if reason in MEMORY_FINDINGS else "MEMORY_GUARD_BLOCKED",
                "sequence_no": receipt.get("sequence_no"),
                "memory_field": receipt.get("memory_field"),
            })
    return findings
