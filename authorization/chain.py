from datetime import datetime, timedelta, timezone

from agents.models.delegation import DEFAULT_TTL_MINUTES, DelegationRecord
from authorization.delegation_signing import sign_delegation, verify_delegation
from authorization.revocation import RevocationList

MAX_CHAIN_DEPTH = 3


class AuthorizationUnavailableError(Exception):
    """An authorization dependency could not complete its check."""


def parse_expiry(raw) -> datetime | None:
    """Return a timezone-aware datetime, or None if missing, malformed or naive."""
    if not isinstance(raw, str) or not raw:
        return None
    try:
        value = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return value if value.tzinfo is not None else None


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
    if not chain:
        return "NO_DELEGATION"

    if any(not verify_delegation(link) for link in chain):
        return "INVALID_SIGNATURE"

    root, leaf = chain[0], chain[-1]
    if root.get("signer_id") not in trusted_issuers:
        return "UNTRUSTED_ISSUER"
    if leaf.get("agent_id") != request_agent_id:
        return "AGENT_MISMATCH"
    if any(link.get("workflow_id") != request_workflow_id for link in chain):
        return "WORKFLOW_MISMATCH"

    if len(chain) > max_depth:
        return "DEPTH_EXCEEDED"

    expiries = []
    for link in chain:
        expiry = parse_expiry(link.get("expires_at_utc"))
        if expiry is None:
            return "INVALID_EXPIRY"
        if now >= expiry:
            return "DELEGATION_EXPIRED"
        expiries.append(expiry)

    if root.get("parent_delegation_id", ""):
        return "BROKEN_CHAIN"  # root-level link claims a parent that was not supplied

    for i in range(1, len(chain)):
        parent, child = chain[i - 1], chain[i]
        if (
            child.get("parent_delegation_id") != parent.get("delegation_id")
            or child.get("signer_id") != parent.get("agent_id")
            or child.get("parent_agent_id") != parent.get("agent_id")
        ):
            return "BROKEN_CHAIN"
        if not set(child.get("allowed_actions", [])) <= set(
            parent.get("allowed_actions", [])
        ):
            return "PRIVILEGE_ESCALATION"
        if expiries[i] > expiries[i - 1]:
            return "EXPIRY_EXCEEDS_PARENT"

    for link in chain:
        try:
            revoked = revocations.is_revoked(str(link.get("delegation_id", "")))
        except Exception as exc:
            raise AuthorizationUnavailableError("Revocation check failed") from exc
        if revoked:
            return "DELEGATION_REVOKED"

    return None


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