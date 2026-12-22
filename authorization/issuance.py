from audit.receipts import AuditLog, audit_log as default_audit_log
from authorization.chain import issue_child_delegation
from authorization.crypto import record_hash


class DelegationRecordingError(Exception):
    """Raised when a delegation issuance cannot be written to the audit log."""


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