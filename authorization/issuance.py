from audit.receipts import (
    AUDIT_SIGNER_ID,
    AuditLog,
    audit_log as default_audit_log,
    compute_event_hash,
)
from authorization.chain import issue_child_delegation
from authorization.crypto import canonical_bytes, record_hash
from authorization.identity import key_registry


class DelegationRecordingError(Exception):
    """Raised when a delegation issuance cannot be written to the audit log."""


def validate_recorded_issuance(
    chain: list[dict], receipts: list[dict], before_sequence: int
) -> str | None:
    """Require one authentic issuance receipt matching each delegation."""
    for delegation in chain:
        matches = [
            receipt for receipt in receipts
            if receipt.get("event_type") == "delegation_issued"
            and receipt.get("delegation_id") == delegation.get("delegation_id")
            and isinstance(receipt.get("sequence_no"), int)
            and receipt["sequence_no"] < before_sequence
        ]
        if not matches:
            return "UNRECORDED_DELEGATION"
        if len(matches) != 1:
            return "DUPLICATE_DELEGATION_ISSUANCE"
        receipt = matches[0]
        signed = {key: value for key, value in receipt.items() if key != "signature"}
        if (
            receipt.get("workflow_id") != delegation.get("workflow_id")
            or receipt.get("signer_id") != AUDIT_SIGNER_ID
            or receipt.get("event_hash") != compute_event_hash(receipt)
            or not key_registry.verify(
                AUDIT_SIGNER_ID, canonical_bytes(signed), receipt.get("signature", "")
            )
        ):
            return "INVALID_ISSUANCE_RECEIPT"
        if receipt.get("delegation_hash") != record_hash(delegation):
            return "DELEGATION_HASH_MISMATCH"
    return None


def record_issuance(delegation: dict, audit: AuditLog | None = None) -> dict:
    audit = audit if audit is not None else default_audit_log
    try:
        return audit.append(
            delegation["workflow_id"],
            "delegation_issued",
            {
                "issuer_id": delegation.get("signer_id", ""),
                "agent_id": delegation.get("agent_id", ""),
                "delegation_id": delegation["delegation_id"],
                "parent_delegation_id": delegation.get("parent_delegation_id", ""),
                "allowed_actions": list(delegation.get("allowed_actions", [])),
                "expires_at_utc": delegation.get("expires_at_utc", ""),
                "delegation_hash": record_hash(delegation),
                "delegation": delegation,
                "delegation_evidence_version": 1,
            },
        )
    except Exception as exc:
        raise DelegationRecordingError("could not record delegation issuance") from exc


def issue_and_record_child(
    parent: dict,
    issuer_id: str,
    child_agent_id: str,
    task: str,
    allowed_actions: list[str],
    audit: AuditLog | None = None,
) -> dict:
    """Issue a narrowed child delegation and record it. Fails closed on audit failure."""
    child = issue_child_delegation(
        parent, issuer_id, child_agent_id, task, allowed_actions
    )
    record_issuance(child, audit)
    return child