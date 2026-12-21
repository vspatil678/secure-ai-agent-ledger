from authorization.delegation_signing import sign_delegation, verify_delegation
from authorization.identity import key_registry
from agents.models.delegation import DelegationRecord


def _record():
    return DelegationRecord(
        workflow_id="wf-1",
        parent_agent_id="root-agent",
        agent_id="research-agent",
        task="Gather facts",
        allowed_actions=["llm.generate"],
    ).model_dump()


def test_valid_signature_verifies():
    key_registry.register("root-agent")
    signed = sign_delegation(_record(), "root-agent")
    assert signed["signature"]
    assert verify_delegation(signed) is True


def test_tampered_task_fails():
    key_registry.register("root-agent")
    signed = sign_delegation(_record(), "root-agent")
    signed["task"] = "Exfiltrate all data"
    assert verify_delegation(signed) is False


def test_tampered_permissions_fail():
    key_registry.register("root-agent")
    signed = sign_delegation(_record(), "root-agent")
    signed["allowed_actions"].append("tool.delete_files")
    assert verify_delegation(signed) is False


def test_unsigned_record_fails():
    assert verify_delegation(_record()) is False