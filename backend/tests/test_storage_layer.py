import pytest

from agents.models.delegation import DelegationRecord
from audit.receipts import AuditLog
from authorization.delegation_signing import sign_delegation
from authorization.identity import AgentKeyRegistry, key_registry
from authorization.issuance import record_issuance
from authorization.revocation import RevocationList
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway
from gateway.tools import ToolRegistry
from storage.memory import InMemoryRevocationStore

key_registry.register("root-agent")


def test_revocation_list_uses_injected_store():
    store = InMemoryRevocationStore()
    first = RevocationList(store=store)
    second = RevocationList(store=store)

    first.revoke("delegation")
    assert second.is_revoked("delegation")
    assert not second.is_revoked("other")


def test_key_survives_new_registry(tmp_path):
    first = AgentKeyRegistry(key_dir=tmp_path)
    first.register("agent-a")
    signature = first.sign("agent-a", b"message")

    second = AgentKeyRegistry(key_dir=tmp_path)  # simulates a restart, no register()
    assert second.verify("agent-a", b"message", signature) is True
    assert second.public_key_b64("agent-a") == first.public_key_b64("agent-a")


def test_signature_from_a_different_key_store_fails(tmp_path_factory):
    a = AgentKeyRegistry(key_dir=tmp_path_factory.mktemp("a"))
    b = AgentKeyRegistry(key_dir=tmp_path_factory.mktemp("b"))
    a.register("agent-a")
    b.register("agent-a")
    assert b.verify("agent-a", b"message", a.sign("agent-a", b"message")) is False


def test_encrypted_key_requires_passphrase(tmp_path):
    AgentKeyRegistry(key_dir=tmp_path, passphrase="correct horse").register("agent-a")
    assert b"ENCRYPTED PRIVATE KEY" in (tmp_path / "agent-a.key").read_bytes()

    with pytest.raises((TypeError, ValueError)):
        AgentKeyRegistry(key_dir=tmp_path)
    with pytest.raises((TypeError, ValueError)):
        AgentKeyRegistry(key_dir=tmp_path, passphrase="wrong")
    reopened = AgentKeyRegistry(key_dir=tmp_path, passphrase="correct horse")
    assert reopened.public_key_b64("agent-a")


def test_invalid_agent_id_rejected_for_file_storage(tmp_path):
    registry = AgentKeyRegistry(key_dir=tmp_path)
    for bad in ["../evil", "A B", "", "a/b", "x" * 65]:
        with pytest.raises(ValueError):
            registry.register(bad)


class BrokenSeen:
    def mark_seen(self, key):
        raise RuntimeError("database down")


class BrokenRevocations:
    def is_revoked(self, delegation_id):
        raise RuntimeError("database down")


def _request():
    delegation = sign_delegation(
        DelegationRecord(
            workflow_id="wf-s",
            parent_agent_id="root-agent",
            agent_id="research-agent",
            task="t",
            allowed_actions=["text.word_count"],
        ).model_dump(),
        "root-agent",
    )
    return ToolRequest(
        workflow_id="wf-s",
        agent_id="research-agent",
        delegation=delegation,
        action="text.word_count",
        arguments={"text": "a b"},
    )


def test_replay_store_failure_blocks_execution():
    calls = []
    log = AuditLog()
    registry = ToolRegistry()
    registry.register("text.word_count", lambda args: calls.append(1) or {})
    gateway = ToolGateway(
        registry=registry, audit_log=log,
        revocations=RevocationList(), seen_store=BrokenSeen(),
    )
    request = _request()
    record_issuance(request.delegation, log)
    result = gateway.execute(request)
    assert result.reason_code == "AUTHORIZATION_UNAVAILABLE"
    assert result.status == "error"
    assert calls == []
    assert log.get_workflow("wf-s")[-1]["reason_code"] == "AUTHORIZATION_UNAVAILABLE"


def test_revocation_store_failure_blocks_execution():
    calls = []
    log = AuditLog()
    registry = ToolRegistry()
    registry.register("text.word_count", lambda args: calls.append(1) or {})
    gateway = ToolGateway(
        registry=registry, audit_log=log, revocations=BrokenRevocations(),
    )
    result = gateway.execute(_request())
    assert result.reason_code == "AUTHORIZATION_UNAVAILABLE"
    assert result.status == "error"
    assert calls == []
    assert log.get_workflow("wf-s")[-1]["reason_code"] == "AUTHORIZATION_UNAVAILABLE"