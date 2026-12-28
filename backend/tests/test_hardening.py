from datetime import datetime, timedelta, timezone

from agents.models.delegation import DelegationRecord
from audit.receipts import AuditLog, verify_chain
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from authorization.revocation import RevocationList
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway
from storage.memory import InMemorySeenStore

key_registry.register("root-agent")


def _iso(delta_minutes: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=delta_minutes)).isoformat()


def make_delegation(workflow_id="wf-h", **overrides):
    record = DelegationRecord(
        workflow_id=workflow_id,
        parent_agent_id="root-agent",
        agent_id="research-agent",
        task="test",
        allowed_actions=["text.word_count"],
        **overrides,
    ).model_dump()
    return record


def sign(record):
    return sign_delegation(record, "root-agent")


def make_request(delegation, workflow_id="wf-h", request_id=None):
    kwargs = {"request_id": request_id} if request_id else {}
    return ToolRequest(
        workflow_id=workflow_id,
        agent_id="research-agent",
        delegation=delegation,
        action="text.word_count",
        arguments={"text": "a b c"},
        **kwargs,
    )


def new_gateway(**kwargs):
    return ToolGateway(audit_log=AuditLog(), revocations=RevocationList(), **kwargs)


def test_expired_delegation_denied():
    delegation = sign(make_delegation(expires_at_utc=_iso(-1)))
    result = new_gateway().execute(make_request(delegation))
    assert result.reason_code == "DELEGATION_EXPIRED"


def test_missing_expiry_denied():
    record = make_delegation()
    del record["expires_at_utc"]
    result = new_gateway().execute(make_request(sign(record)))
    assert result.reason_code == "INVALID_EXPIRY"


def test_malformed_expiry_denied():
    delegation = sign(make_delegation(expires_at_utc="not-a-date"))
    result = new_gateway().execute(make_request(delegation))
    assert result.reason_code == "INVALID_EXPIRY"


def test_naive_expiry_denied():
    naive = (datetime.now() + timedelta(minutes=10)).replace(tzinfo=None).isoformat()
    delegation = sign(make_delegation(expires_at_utc=naive))
    result = new_gateway().execute(make_request(delegation))
    assert result.reason_code == "INVALID_EXPIRY"


def test_extended_expiry_is_detected_as_tampering():
    delegation = sign(make_delegation(expires_at_utc=_iso(-1)))
    delegation["expires_at_utc"] = _iso(60 * 24 * 365)
    result = new_gateway().execute(make_request(delegation))
    assert result.reason_code == "INVALID_SIGNATURE"


def test_clock_after_expiry_denied():
    delegation = sign(make_delegation(expires_at_utc=_iso(15)))
    later = datetime.now(timezone.utc) + timedelta(hours=1)
    result = new_gateway(now_fn=lambda: later).execute(make_request(delegation))
    assert result.reason_code == "DELEGATION_EXPIRED"


def test_revoked_delegation_denied():
    revocations = RevocationList()
    delegation = sign(make_delegation())
    log = AuditLog()
    record_issuance(delegation, log)
    gateway = ToolGateway(audit_log=log, revocations=revocations)

    assert gateway.execute(make_request(delegation)).status == "executed"
    revocations.revoke(delegation["delegation_id"])
    result = gateway.execute(make_request(delegation))
    assert result.reason_code == "DELEGATION_REVOKED"


def test_revocation_is_scoped_to_one_delegation():
    revocations = RevocationList()
    log = AuditLog()
    gateway = ToolGateway(audit_log=log, revocations=revocations)
    d1 = sign(make_delegation())
    d2 = sign(make_delegation())
    record_issuance(d2, log)

    revocations.revoke(d1["delegation_id"])

    assert gateway.execute(make_request(d1)).reason_code == "DELEGATION_REVOKED"
    assert gateway.execute(make_request(d2)).status == "executed"


def test_replayed_request_denied():
    request = make_request(sign(make_delegation()))
    log = AuditLog()
    record_issuance(request.delegation, log)
    gateway = ToolGateway(audit_log=log)

    assert gateway.execute(request).status == "executed"
    assert gateway.execute(request).reason_code == "REPLAYED_REQUEST"


def test_shared_seen_store_denies_replay_across_gateways():
    class FalseySeenStore(InMemorySeenStore):
        def __bool__(self):
            return False

    store = FalseySeenStore()
    request = make_request(sign(make_delegation()))
    log = AuditLog()
    record_issuance(request.delegation, log)
    first = ToolGateway(audit_log=log, seen_store=store)
    second = ToolGateway(audit_log=log, seen_store=store)

    assert first.execute(request).status == "executed"
    assert second.execute(request).reason_code == "REPLAYED_REQUEST"


def test_seen_store_defaults_to_factory(monkeypatch):
    store = InMemorySeenStore()
    monkeypatch.setattr("gateway.secure_gateway.seen_requests_backend", lambda: store)
    request = make_request(sign(make_delegation()))
    log = AuditLog()
    record_issuance(request.delegation, log)

    assert ToolGateway(audit_log=log).execute(request).status == "executed"
    assert ToolGateway(audit_log=log).execute(request).reason_code == "REPLAYED_REQUEST"


def test_distinct_requests_both_execute():
    delegation = sign(make_delegation())
    log = AuditLog()
    record_issuance(delegation, log)
    gateway = ToolGateway(audit_log=log)

    assert gateway.execute(make_request(delegation)).status == "executed"
    assert gateway.execute(make_request(delegation)).status == "executed"


def test_replay_attempt_is_audited():
    log = AuditLog()
    gateway = ToolGateway(audit_log=log, revocations=RevocationList())
    request = make_request(sign(make_delegation()))
    record_issuance(request.delegation, log)

    gateway.execute(request)
    gateway.execute(request)

    receipts = log.get_workflow("wf-h")
    assert len(receipts) == 6
    assert receipts[-1]["reason_code"] == "REPLAYED_REQUEST"
    assert verify_chain(receipts) == []