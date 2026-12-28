from datetime import datetime
from typing import Callable

MAX_CHAIN_DEPTH = 3


class AuthorizationUnavailableError(Exception):
    """An authorization dependency could not complete its check."""


def parse_expiry(raw) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        value = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return value if value.tzinfo is not None else None


def validate_chain_policy(
    chain: list[dict],
    *,
    request_agent_id: str,
    request_workflow_id: str,
    trusted_issuers: set[str],
    verify_signature: Callable[[dict], bool],
    is_revoked: Callable[[str], bool],
    now: datetime,
    max_depth: int = MAX_CHAIN_DEPTH,
) -> str | None:
    if not chain:
        return "NO_DELEGATION"
    if any(not verify_signature(link) for link in chain):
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

    if (
        root.get("parent_delegation_id", "")
        or root.get("parent_agent_id") != root.get("signer_id")
    ):
        return "BROKEN_CHAIN"
    for i in range(1, len(chain)):
        parent, child = chain[i - 1], chain[i]
        if (
            child.get("parent_delegation_id") != parent.get("delegation_id")
            or child.get("signer_id") != parent.get("agent_id")
            or child.get("parent_agent_id") != parent.get("agent_id")
        ):
            return "BROKEN_CHAIN"
        if not set(child.get("allowed_actions", [])) <= set(parent.get("allowed_actions", [])):
            return "PRIVILEGE_ESCALATION"
        if expiries[i] > expiries[i - 1]:
            return "EXPIRY_EXCEEDS_PARENT"

    for link in chain:
        try:
            revoked = is_revoked(str(link.get("delegation_id", "")))
        except Exception as exc:
            raise AuthorizationUnavailableError("Revocation check failed") from exc
        if revoked:
            return "DELEGATION_REVOKED"
    return None
