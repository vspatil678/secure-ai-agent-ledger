from datetime import datetime, timedelta, timezone

import pytest

from agents.models.delegation import DelegationRecord
from audit.receipts import AuditLog
from authorization.chain import issue_child_delegation, parse_expiry
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from authorization.revocation import RevocationList
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway

for _agent in ("root-agent", "research-agent", "sub-agent-1", "sub-agent-2"):
    key_registry.register(_agent)

WF = "wf-c"


def root_grant(agent="research-agent", actions=("llm.generate", "text.word_count"),
               workflow_id=WF, **overrides):
    record = DelegationRecord(
        workflow_id=workflow_id,
        parent_agent_id="root-agent",
        agent_id=agent,
        task="t",
        allowed_actions=list(actions),
        **overrides,
    ).model_dump()
    return sign_delegation(record, "root-agent")


def forge_child(parent, issuer, agent, actions, **overrides):
    """Build a child WITHOUT the safety checks in issue_child_delegation."""
    fields = dict(
        workflow_id=parent["workflow_id"],
        parent_agent_id=parent["agent_id"],
        agent_id=agent,
        task="forged",
        allowed_actions=list(actions),
        parent_delegation_id=parent["delegation_id"],
        expires_at_utc=parent["expires_at_utc"],
    )
    fields.update(overrides)
    return sign_delegation(DelegationRecord(**fields).model_dump(), issuer)


def make_request(chain, workflow_id=WF, action="text.word_count"):
    leaf = chain[-1]
    return ToolRequest(
        workflow_id=workflow_id,
        agent_id=leaf["agent_id"],
        delegation=leaf,
        delegation_chain=chain[:-1],
        action=action,
        arguments={"text": "a b c d"},
    )


def new_gateway(**kwargs):
    return ToolGateway(audit_log=AuditLog(), revocations=RevocationList(), **kwargs)


def test_valid_two_link_chain_executes():
    parent = root_grant()
    child = issue_child_delegation(
        parent, "research-agent", "sub-agent-1", "count", ["text.word_count"]
    )
    log = AuditLog()
    for delegation in (parent, child):
        record_issuance(delegation, log)
    result = ToolGateway(audit_log=log).execute(make_request([parent, child]))
    assert result.status == "executed"
    assert result.output == {"word_count": 4}


def test_chain_at_max_depth_executes():
    d1 = root_grant()
    d2 = issue_child_delegation(d1, "research-agent", "sub-agent-1", "t", ["text.word_count"])
    d3 = issue_child_delegation(d2, "sub-agent-1", "sub-agent-2", "t", ["text.word_count"])
    log = AuditLog()
    for delegation in (d1, d2, d3):
        record_issuance(delegation, log)
    assert ToolGateway(audit_log=log).execute(make_request([d1, d2, d3])).status == "executed"


def test_chain_over_max_depth_denied():
    d1 = root_grant()
    d2 = issue_child_delegation(d1, "research-agent", "sub-agent-1", "t", ["text.word_count"])
    d3 = issue_child_delegation(d2, "sub-agent-1", "sub-agent-2", "t", ["text.word_count"])
    d4 = issue_child_delegation(d3, "sub-agent-2", "sub-agent-3", "t", ["text.word_count"])
    result = new_gateway().execute(make_request([d1, d2, d3, d4]))
    assert result.reason_code == "DEPTH_EXCEEDED"


def test_issuing_escalated_child_refused():
    parent = root_grant(actions=("llm.generate",))
    with pytest.raises(ValueError):
        issue_child_delegation(
            parent, "research-agent", "sub-agent-1", "t", ["text.word_count"]
        )


def test_issuing_from_wrong_subject_refused():
    parent = root_grant()
    with pytest.raises(ValueError):
        issue_child_delegation(parent, "sub-agent-2", "sub-agent-1", "t", ["llm.generate"])


def test_forged_escalation_denied_by_gateway():
    parent = root_grant(actions=("llm.generate",))
    child = forge_child(parent, "research-agent", "sub-agent-1", ["text.word_count"])
    result = new_gateway().execute(make_request([parent, child]))
    assert result.reason_code == "PRIVILEGE_ESCALATION"


def test_child_without_parent_chain_denied():
    parent = root_grant()
    child = issue_child_delegation(
        parent, "research-agent", "sub-agent-1", "t", ["text.word_count"]
    )
    result = new_gateway().execute(make_request([child]))  # parent omitted
    assert result.reason_code == "UNTRUSTED_ISSUER"


def test_wrong_issuer_denied():
    parent = root_grant()
    child = forge_child(parent, "sub-agent-2", "sub-agent-1", ["text.word_count"])
    result = new_gateway().execute(make_request([parent, child]))
    assert result.reason_code == "BROKEN_CHAIN"


def test_wrong_parent_link_denied():
    parent = root_grant()
    child = forge_child(
        parent, "research-agent", "sub-agent-1", ["text.word_count"],
        parent_delegation_id="some-other-delegation",
    )
    result = new_gateway().execute(make_request([parent, child]))
    assert result.reason_code == "BROKEN_CHAIN"


def test_child_expiry_cannot_outlive_parent():
    parent = root_grant()
    later = (parse_expiry(parent["expires_at_utc"]) + timedelta(minutes=10)).isoformat()
    child = forge_child(
        parent, "research-agent", "sub-agent-1", ["text.word_count"], expires_at_utc=later
    )
    result = new_gateway().execute(make_request([parent, child]))
    assert result.reason_code == "EXPIRY_EXCEEDS_PARENT"


def test_tampered_ancestor_denied():
    parent = root_grant(actions=("llm.generate",))
    child = forge_child(parent, "research-agent", "sub-agent-1", ["llm.generate"])
    parent["allowed_actions"].append("text.word_count")  # edit after signing
    result = new_gateway().execute(make_request([parent, child]))
    assert result.reason_code == "INVALID_SIGNATURE"


def test_chain_from_other_workflow_denied():
    parent = root_grant(workflow_id="wf-other")
    child = issue_child_delegation(
        parent, "research-agent", "sub-agent-1", "t", ["text.word_count"]
    )
    result = new_gateway().execute(make_request([parent, child], workflow_id=WF))
    assert result.reason_code == "WORKFLOW_MISMATCH"


def test_leaf_permissions_are_enforced():
    parent = root_grant()
    child = issue_child_delegation(
        parent, "research-agent", "sub-agent-1", "t", ["llm.generate"]
    )
    result = new_gateway().execute(make_request([parent, child], action="text.word_count"))
    assert result.reason_code == "ACTION_NOT_ALLOWED"


def test_revoking_parent_revokes_child():
    revocations = RevocationList()
    log = AuditLog()
    gateway = ToolGateway(audit_log=log, revocations=revocations)
    parent = root_grant()
    child = issue_child_delegation(
        parent, "research-agent", "sub-agent-1", "t", ["text.word_count"]
    )
    for delegation in (parent, child):
        record_issuance(delegation, log)

    assert gateway.execute(make_request([parent, child])).status == "executed"
    revocations.revoke(parent["delegation_id"])
    result = gateway.execute(make_request([parent, child]))
    assert result.reason_code == "DELEGATION_REVOKED"


def test_expired_chain_denied():
    parent = root_grant()
    child = issue_child_delegation(
        parent, "research-agent", "sub-agent-1", "t", ["text.word_count"]
    )
    later = datetime.now(timezone.utc) + timedelta(hours=1)
    result = new_gateway(now_fn=lambda: later).execute(make_request([parent, child]))
    assert result.reason_code == "DELEGATION_EXPIRED"


def test_chain_ids_recorded_in_audit():
    log = AuditLog()
    gateway = ToolGateway(audit_log=log, revocations=RevocationList())
    parent = root_grant()
    child = issue_child_delegation(
        parent, "research-agent", "sub-agent-1", "t", ["text.word_count"]
    )
    gateway.execute(make_request([parent, child]))

    intent = log.get_workflow(WF)[0]
    assert intent["delegation_chain_ids"] == [
        parent["delegation_id"],
        child["delegation_id"],
    ]