from datetime import datetime

from audit.verification import SignatureVerifier, verify_chain

MEMORY_FINDINGS = {
    "MEMORY_INVALID_CONTENT",
    "MEMORY_INTEGRITY_MISMATCH",
    "MEMORY_PROVENANCE_INVALID",
    "MEMORY_INSTRUCTION_SUSPECTED",
    "MEMORY_SCAN_LIMIT_EXCEEDED",
    "MEMORY_RECIPIENT_INVALID",
}


def verify_memory_guard(receipts: list[dict]) -> list[dict]:
    findings = []
    for receipt in receipts:
        if receipt.get("event_type") == "persistent_memory_blocked":
            findings.append({
                "code": "PERSISTENT_MEMORY_REJECTED", "sequence_no": receipt.get("sequence_no"),
            })
    return findings


def verify_persistent_memory(receipts: list[dict], verifier: SignatureVerifier) -> list[dict]:
    findings = []
    starts = [r for r in receipts if r.get("event_type") == "workflow_started"]
    for receipt in receipts:
        if receipt.get("event_type") != "persistent_memory_consumed":
            continue
        history = receipt.get("memory_history")
        valid = isinstance(history, list) and len(history) == 2 and all(
            isinstance(item, dict) for item in history
        )
        if valid:
            try:
                proposal, approval = history
                valid = (
                    not verify_chain(history, verifier)
                    and proposal.get("event_type") == "persistent_memory_proposed"
                    and approval.get("event_type") == "persistent_memory_approved"
                    and proposal.get("workflow_id") == f"system-memory-{receipt.get('memory_id')}"
                    and approval.get("workflow_id") == proposal.get("workflow_id")
                    and proposal.get("memory_id") == approval.get("memory_id") == receipt.get("memory_id")
                    and approval.get("proposal_event_id") == proposal.get("event_id")
                    and proposal.get("owner") == receipt.get("owner")
                    and isinstance(approval.get("approved_by"), str)
                    and approval.get("approved_by") != proposal.get("owner")
                    and proposal.get("content_hash") == receipt.get("content_hash")
                    and datetime.fromisoformat(proposal["expires_at"])
                    > datetime.fromisoformat(receipt["timestamp_utc"])
                    >= datetime.fromisoformat(approval["timestamp_utc"])
                    and len(starts) == 1
                    and starts[0].get("initiated_by") == receipt.get("owner")
                    and receipt.get("memory_id") in starts[0].get("memory_ids", [])
                    and receipt.get("agent_id") in {"research-agent", "analysis-agent", "root-agent"}
                )
            except (KeyError, TypeError, ValueError):
                valid = False
        if not valid:
            findings.append({
                "code": "PERSISTENT_MEMORY_EVIDENCE_INVALID", "sequence_no": receipt.get("sequence_no"),
            })
    return findings
