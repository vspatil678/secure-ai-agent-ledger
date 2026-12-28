from datetime import datetime, timedelta, timezone

from agents.models.delegation import DEFAULT_TTL_MINUTES, DelegationRecord
from authorization.delegation_signing import sign_delegation, verify_delegation
from authorization.policy import (
    MAX_CHAIN_DEPTH, AuthorizationUnavailableError, parse_expiry, validate_chain_policy,
)
from authorization.revocation import RevocationList

def validate_chain(
    chain: list[dict],
    *,
    request_agent_id: str,
    request_workflow_id: str,
    trusted_issuers: set[str],
    revocations: RevocationList,
    now: datetime,
    max_depth: int = MAX_CHAIN_DEPTH,
) -> str | None:
    """Validate a root-first delegation chain. Returns a denial code, or None if valid."""
    return validate_chain_policy(
        chain,
        request_agent_id=request_agent_id,
        request_workflow_id=request_workflow_id,
        trusted_issuers=trusted_issuers,
        verify_signature=verify_delegation,
        is_revoked=revocations.is_revoked,
        now=now,
        max_depth=max_depth,
    )


def issue_child_delegation(
    parent: dict,
    issuer_id: str,
    child_agent_id: str,
    task: str,
    allowed_actions: list[str],
) -> dict:
    """Create a signed child delegation that can only narrow its parent's authority."""
    if parent.get("agent_id") != issuer_id:
        raise ValueError("Issuer is not the subject of the parent delegation")

    not_held = set(allowed_actions) - set(parent.get("allowed_actions", []))
    if not_held:
        raise ValueError(f"Cannot delegate permissions not held: {sorted(not_held)}")

    parent_expiry = parse_expiry(parent.get("expires_at_utc"))
    if parent_expiry is None:
        raise ValueError("Parent delegation has no valid expiry")
    default_expiry = datetime.now(timezone.utc) + timedelta(minutes=DEFAULT_TTL_MINUTES)

    record = DelegationRecord(
        workflow_id=parent["workflow_id"],
        parent_agent_id=issuer_id,
        agent_id=child_agent_id,
        task=task,
        allowed_actions=list(allowed_actions),
        parent_delegation_id=parent["delegation_id"],
        expires_at_utc=min(default_expiry, parent_expiry).isoformat(),
    ).model_dump()
    return sign_delegation(record, issuer_id)