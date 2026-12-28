from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from agents.models.delegation import DelegationRecord
from audit.receipts import AuditLog
from authorization.chain import issue_child_delegation
from authorization.crypto import record_hash
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from verification.service import create_app

WF = "wf-authority"
TOKEN = "test-verifier-token-" + "x" * 32

for agent in ("root-agent", "research-agent"):
    key_registry.register(agent)


@pytest.fixture
def keys():
    return {agent: key_registry.public_key_b64(agent) for agent in ("root-agent", "research-agent")}


def signed_root(**overrides):
    fields = {
        "workflow_id": WF, "parent_agent_id": "root-agent", "agent_id": "research-agent",
        "task": "test", "allowed_actions": ["text.word_count"],
    }
    fields.update(overrides)
    return sign_delegation(DelegationRecord(**fields).model_dump(), "root-agent")


def execution(log, chain, action="text.word_count"):
    intent = log.append(WF, "intent", {
        "agent_id": chain[-1]["agent_id"], "action": action,
        "delegation_chain_ids": [d["delegation_id"] for d in chain],
        "delegation_chain_hashes": [record_hash(d) for d in chain],
    })
    log.append(WF, "authorization_granted", {
        "intent_event_id": intent["event_id"], "agent_id": chain[-1]["agent_id"],
        "action": action,
    })
    log.append(WF, "outcome", {
        "intent_event_id": intent["event_id"], "status": "executed",
    })


def verify(log, keys):
    client = TestClient(
        create_app(key_registry.public_key_b64("gateway"), TOKEN, agent_public_keys=keys),
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    response = client.post("/verify", json={
        "workflow_id": WF, "receipts": log.get_workflow(WF), "batches": [],
    })
    assert response.status_code == 200
    result = response.json()
    return result, {finding["code"] for finding in result["findings"]}


def test_independently_verifies_signed_delegation_chain(keys):
    log = AuditLog()
    root = signed_root()
    child = issue_child_delegation(root, "research-agent", "research-worker", "test", ["text.word_count"])
    for delegation in (root, child):
        record_issuance(delegation, log)
    execution(log, [root, child])

    report, codes = verify(log, keys)
    assert report["independent_authority"] == "checked"
    assert codes == set()


def test_detects_invalid_agent_signature_even_when_gateway_receipts_are_valid(keys):
    log = AuditLog()
    delegation = signed_root()
    delegation["task"] = "modified after signing"
    record_issuance(delegation, log)
    execution(log, [delegation])

    report, codes = verify(log, keys)
    assert report["no_findings"] is False
    assert "AUTHORITY_INVALID_SIGNATURE" in codes


def test_detects_escalation_in_signed_child(keys):
    log = AuditLog()
    parent = signed_root(allowed_actions=["llm.generate"])
    child = sign_delegation(DelegationRecord(
        workflow_id=WF, parent_agent_id="research-agent", agent_id="research-worker",
        task="test", allowed_actions=["text.word_count"],
        parent_delegation_id=parent["delegation_id"], expires_at_utc=parent["expires_at_utc"],
    ).model_dump(), "research-agent")
    for delegation in (parent, child):
        record_issuance(delegation, log)
    execution(log, [parent, child])

    _, codes = verify(log, keys)
    assert "AUTHORITY_PRIVILEGE_ESCALATION" in codes


@pytest.mark.parametrize(("revoked_before", "expected"), [
    (True, True), (False, False),
])
def test_checks_revocation_at_execution_time(keys, revoked_before, expected):
    log = AuditLog()
    delegation = signed_root()
    record_issuance(delegation, log)
    if revoked_before:
        log.append(WF, "delegation_revoked", {"delegation_id": delegation["delegation_id"]})
    execution(log, [delegation])
    if not revoked_before:
        log.append(WF, "delegation_revoked", {"delegation_id": delegation["delegation_id"]})

    _, codes = verify(log, keys)
    assert ("AUTHORITY_DELEGATION_REVOKED" in codes) is expected


def test_checks_expiry_at_execution_time(keys):
    log = AuditLog()
    expired = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    delegation = signed_root(expires_at_utc=expired)
    record_issuance(delegation, log)
    execution(log, [delegation])
    _, codes = verify(log, keys)
    assert "AUTHORITY_DELEGATION_EXPIRED" in codes


def test_legacy_hash_only_evidence_is_partial_not_falsely_verified(keys):
    log = AuditLog()
    delegation = signed_root()
    log.append(WF, "delegation_issued", {
        "delegation_id": delegation["delegation_id"], "delegation_hash": record_hash(delegation),
    })
    execution(log, [delegation])
    result, codes = verify(log, keys)
    assert result["independent_authority"] == "partial"
    assert codes == set()


def test_missing_new_evidence_and_unpinned_keys_are_not_silently_trusted(keys):
    delegation = signed_root()
    log = AuditLog()
    log.append(WF, "delegation_issued", {
        "delegation_id": delegation["delegation_id"], "delegation_hash": record_hash(delegation),
        "delegation_evidence_version": 1,
    })
    execution(log, [delegation])
    _, codes = verify(log, keys)
    assert "AUTHORITY_EVIDENCE_MISSING" in codes

    log = AuditLog()
    child = issue_child_delegation(delegation, "research-agent", "research-worker", "test", ["text.word_count"])
    for item in (delegation, child):
        record_issuance(item, log)
    execution(log, [delegation, child])
    result, codes = verify(log, {"root-agent": keys["root-agent"]})
    assert result["independent_authority"] == "partial"
    assert "AUTHORITY_KEY_UNAVAILABLE" in codes


def test_unconfigured_keys_report_not_checked(keys):
    log = AuditLog()
    delegation = signed_root()
    record_issuance(delegation, log)
    execution(log, [delegation])
    result, _ = verify(log, {})
    assert result["independent_authority"] == "not_checked"


@pytest.mark.parametrize(("decisions", "action", "expected"), [
    (0, "text.word_count", "AUTHORITY_DECISION_MISSING"),
    (2, "text.word_count", "AUTHORITY_DECISION_MISSING"),
    (1, "other.action", "AUTHORITY_DECISION_INVALID"),
])
def test_missing_duplicate_or_mismatched_decisions_are_reported(keys, decisions, action, expected):
    log = AuditLog()
    delegation = signed_root()
    record_issuance(delegation, log)
    intent = log.append(WF, "intent", {
        "agent_id": delegation["agent_id"], "action": "text.word_count",
        "delegation_chain_ids": [delegation["delegation_id"]],
        "delegation_chain_hashes": [record_hash(delegation)],
    })
    for _ in range(decisions):
        log.append(WF, "authorization_granted", {
            "intent_event_id": intent["event_id"], "agent_id": delegation["agent_id"],
            "action": action,
        })
    log.append(WF, "outcome", {"intent_event_id": intent["event_id"], "status": "executed"})
    _, codes = verify(log, keys)
    assert expected in codes


def test_future_issuance_and_unauthorized_action_are_reported(keys):
    log = AuditLog()
    delegation = signed_root(timestamp_utc=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat())
    record_issuance(delegation, log)
    execution(log, [delegation])
    assert "AUTHORITY_TIMESTAMP_INVALID" in verify(log, keys)[1]

    log = AuditLog()
    delegation = signed_root()
    record_issuance(delegation, log)
    execution(log, [delegation], action="other.action")
    assert "AUTHORITY_ACTION_NOT_ALLOWED" in verify(log, keys)[1]
