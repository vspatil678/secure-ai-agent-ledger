import agents.analysis_agent.agent as analysis_mod
import agents.research_agent.agent as research_mod
import agents.root_agent.agent as root_mod
from agents.models.delegation import DelegationRecord
from agents.orchestration.graph import create_agent_graph
from audit.coverage import verify_delegation_coverage
from audit.receipts import AuditLog, audit_log, verify_chain
from authorization.chain import issue_child_delegation
from authorization.crypto import record_hash
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import (
    DelegationRecordingError,
    issue_and_record_child,
    record_issuance,
)
from authorization.revocation import RevocationList
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway

for _agent in ("root-agent", "research-agent", "research-worker"):
    key_registry.register(_agent)

WF = "wf-i"


def root_grant(actions=("llm.generate", "text.word_count")):
    record = DelegationRecord(
        workflow_id=WF,
        parent_agent_id="root-agent",
        agent_id="research-agent",
        task="t",
        allowed_actions=list(actions),
    ).model_dump()
    return sign_delegation(record, "root-agent")


def call(gateway, chain):
    leaf = chain[-1]
    return gateway.execute(
        ToolRequest(
            workflow_id=WF,
            agent_id=leaf["agent_id"],
            delegation=leaf,
            delegation_chain=chain[:-1],
            action="text.word_count",
            arguments={"text": "a b c"},
        )
    )


def codes(findings):
    return {f["code"] for f in findings}


def test_issuance_is_recorded():
    log = AuditLog()
    delegation = root_grant()
    receipt = record_issuance(delegation, log)

    assert receipt["event_type"] == "delegation_issued"
    assert receipt["delegation_id"] == delegation["delegation_id"]
    assert receipt["delegation_hash"] == record_hash(delegation)
    assert verify_chain(log.get_workflow(WF)) == []


def test_child_issuance_records_parent_link():
    log = AuditLog()
    parent = root_grant()
    child = issue_and_record_child(
        parent, "research-agent", "research-worker", "t", ["text.word_count"], audit=log
    )
    receipt = log.get_workflow(WF)[0]

    assert receipt["parent_delegation_id"] == parent["delegation_id"]
    assert receipt["issuer_id"] == "research-agent"
    assert receipt["delegation_id"] == child["delegation_id"]


def test_recording_failure_blocks_delegation():
    class BrokenLog:
        def append(self, *args, **kwargs):
            raise RuntimeError("audit store down")

    parent = root_grant()
    try:
        issue_and_record_child(
            parent, "research-agent", "research-worker", "t",
            ["text.word_count"], audit=BrokenLog(),
        )
        raised = False
    except DelegationRecordingError:
        raised = True
    assert raised


def test_fully_recorded_chain_has_no_findings():
    log = AuditLog()
    parent = root_grant()
    record_issuance(parent, log)
    child = issue_and_record_child(
        parent, "research-agent", "research-worker", "t", ["text.word_count"], audit=log
    )
    gateway = ToolGateway(audit_log=log, revocations=RevocationList())

    assert call(gateway, [parent, child]).status == "executed"
    receipts = log.get_workflow(WF)
    assert verify_chain(receipts) == []
    assert verify_delegation_coverage(receipts) == []


def test_unrecorded_delegation_is_flagged():
    # Valid signatures, but the child was never recorded as issued
    # (for example, a compromised sub-agent key).
    log = AuditLog()
    parent = root_grant()
    record_issuance(parent, log)
    child = issue_child_delegation(
        parent, "research-agent", "research-worker", "t", ["text.word_count"]
    )
    gateway = ToolGateway(audit_log=log, revocations=RevocationList())

    assert call(gateway, [parent, child]).status == "executed"
    findings = verify_delegation_coverage(log.get_workflow(WF))
    assert codes(findings) == {"UNRECORDED_DELEGATION"}
    assert findings[0]["delegation_id"] == child["delegation_id"]


def test_denied_request_with_unrecorded_delegation_not_flagged():
    log = AuditLog()
    parent = root_grant(actions=("llm.generate",))
    record_issuance(parent, log)
    forged = DelegationRecord(
        workflow_id=WF,
        parent_agent_id="research-agent",
        agent_id="research-worker",
        task="forged",
        allowed_actions=["text.word_count"],
        parent_delegation_id=parent["delegation_id"],
        expires_at_utc=parent["expires_at_utc"],
    ).model_dump()
    forged = sign_delegation(forged, "research-agent")

    result = call(ToolGateway(audit_log=log, revocations=RevocationList()), [parent, forged])
    assert result.reason_code == "PRIVILEGE_ESCALATION"
    assert verify_delegation_coverage(log.get_workflow(WF)) == []


def test_resigned_delegation_hash_mismatch_flagged():
    log = AuditLog()
    parent = root_grant()
    record_issuance(parent, log)
    child = issue_and_record_child(
        parent, "research-agent", "research-worker", "t", ["text.word_count"], audit=log
    )
    altered = sign_delegation({**child, "task": "something else"}, "research-agent")
    gateway = ToolGateway(audit_log=log, revocations=RevocationList())

    assert call(gateway, [parent, altered]).status == "executed"
    assert "DELEGATION_HASH_MISMATCH" in codes(
        verify_delegation_coverage(log.get_workflow(WF))
    )


def test_workflow_records_sub_delegation(monkeypatch):
    class FakeMessage:
        def __init__(self, content):
            self.content = content

    class FakeLLM:
        def invoke(self, prompt):
            if "Decide which tools" in prompt:
                return FakeMessage(
                    '{"tool_calls":[{"action":"text.word_count","arguments":{"text":"a b c"}}]}'
                )
            if "Decide whether to delegate" in prompt:
                return FakeMessage(
                    '{"delegations":[{"agent":"research-worker","actions":["text.word_count"]}]}'
                )
            return FakeMessage("stub output")

    for module in (root_mod, research_mod, analysis_mod):
        monkeypatch.setattr(module, "create_llm", lambda settings: FakeLLM())

    result = create_agent_graph().invoke({
        "workflow_id": "wf-sub",
        "user_input": "test",
        "research_output": "",
        "analysis_output": "",
        "response": "",
        "execution_status": "pending",
        "delegations": [],
        "tool_results": [],
        "sub_delegations": [],
    })

    research = next(d for d in result["delegations"] if d["agent_id"] == "research-agent")
    assert len(result["sub_delegations"]) == 1
    child = result["sub_delegations"][0]
    assert child["parent_delegation_id"] == research["delegation_id"]
    assert [t["status"] for t in result["tool_results"]] == ["executed", "executed"]

    receipts = audit_log.get_workflow("wf-sub")
    assert [r["event_type"] for r in receipts] == [
        "delegation_issued", "delegation_issued",
        "tool_selection", "intent", "outcome",
        "delegation_selection", "delegation_issued",
        "tool_selection", "intent", "outcome",
    ]
    assert verify_chain(receipts) == []
    assert verify_delegation_coverage(receipts) == []