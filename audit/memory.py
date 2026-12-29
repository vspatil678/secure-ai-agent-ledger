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
        if receipt.get("event_type") == "memory_guard_blocked":
            reason = receipt.get("reason_code")
            findings.append({
                "code": reason if reason in MEMORY_FINDINGS else "MEMORY_GUARD_BLOCKED",
                "sequence_no": receipt.get("sequence_no"),
                "memory_field": receipt.get("memory_field"),
            })
    expected = {
        "research_output": ("research-agent", ["analysis-agent", "root-agent"]),
        "analysis_output": ("analysis-agent", ["root-agent"]),
    }
    by_id = {r.get("event_id"): r for r in receipts}
    for handoff in receipts:
        if handoff.get("event_type") != "memory_handoff" or handoff.get("handoff_version") != 1:
            continue
        field = handoff.get("memory_field")
        producer, recipients = expected.get(field, ("", []))
        source = by_id.get(handoff.get("source_outcome_event_id"), {})
        if (
            not producer or handoff.get("agent_id") != producer
            or handoff.get("recipients") != recipients
            or source.get("event_type") != "outcome"
            or source.get("agent_id") != producer
            or source.get("action") != "llm.generate"
            or source.get("status") != "executed"
            or type(source.get("sequence_no")) is not int
            or source["sequence_no"] >= handoff["sequence_no"]
        ):
            findings.append({"code": "MEMORY_PROVENANCE_INVALID", "sequence_no": handoff["sequence_no"]})
        consumed = [
            r for r in receipts
            if r.get("event_type") == "memory_handoff_consumed"
            and r.get("handoff_event_id") == handoff.get("event_id")
        ]
        completed = any(
            r.get("event_type") == "workflow_finished" and r.get("status") == "completed"
            for r in receipts
        )
        for recipient in recipients:
            if completed and not any(r.get("agent_id") == recipient for r in consumed):
                findings.append({
                    "code": "MEMORY_CONSUMPTION_MISSING",
                    "sequence_no": handoff["sequence_no"], "agent_id": recipient,
                })
    for consumption in receipts:
        if consumption.get("event_type") != "memory_handoff_consumed":
            continue
        handoff = by_id.get(consumption.get("handoff_event_id"), {})
        if (
            handoff.get("event_type") != "memory_handoff"
            or consumption.get("agent_id") not in handoff.get("recipients", [])
            or consumption.get("memory_field") != handoff.get("memory_field")
            or consumption.get("content_hash") != handoff.get("content_hash")
            or type(handoff.get("sequence_no")) is not int
            or handoff["sequence_no"] >= consumption["sequence_no"]
        ):
            findings.append({
                "code": "MEMORY_CONSUMPTION_INVALID", "sequence_no": consumption["sequence_no"],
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
