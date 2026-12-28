from agents.delegation_selection import ALLOWED_DELEGATES, DELEGATED_TASK
from authorization.issuance import DelegationRecordingError, issue_and_record_child


def refusal_code(parent: dict, proposal) -> str | None:
    if proposal.agent not in ALLOWED_DELEGATES:
        return "UNKNOWN_DELEGATE"
    if set(proposal.actions) - set(parent.get("allowed_actions", [])):
        return "PRIVILEGE_ESCALATION"
    return None


def apply_delegations(*, issuer_id: str, parent: dict, selection, audit) -> list:
    """Issue or refuse each proposal. Refusals are recorded; a failed refusal
    receipt never turns a refusal into an issuance."""
    outcomes = []
    for proposal in selection.proposals:
        code = refusal_code(parent, proposal)
        child = None
        if code is None:
            try:
                child = issue_and_record_child(
                    parent, issuer_id, proposal.agent, DELEGATED_TASK,
                    list(proposal.actions), audit=audit,
                )
            except DelegationRecordingError:
                code = "AUDIT_UNAVAILABLE"
            except ValueError:
                code = "DELEGATION_REFUSED"

        if child is None:
            try:
                audit.append(
                    parent["workflow_id"],
                    "delegation_refused",
                    {
                        "issuer_id": issuer_id,
                        "parent_delegation_id": parent["delegation_id"],
                        "target_agent": proposal.agent,
                        "requested_actions": list(proposal.actions),
                        "reason_code": code,
                    },
                )
            except Exception:
                pass  # the refusal stands even if it could not be recorded

        outcomes.append(
            {
                "agent": proposal.agent,
                "actions": list(proposal.actions),
                "status": "issued" if child is not None else "refused",
                "reason_code": "OK" if child is not None else code,
                "delegation": child,
            }
        )
    return outcomes