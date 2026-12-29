import json

import agents.analysis_agent.agent as analysis_mod
import agents.research_agent.agent as research_mod
import agents.root_agent.agent as root_mod
from agents.models.delegation import DelegationRecord
from agents.orchestration.graph import create_agent_graph
from audit.receipts import AuditLog, audit_log, compute_event_hash, verify_chain
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway
from gateway.tools import ToolRegistry

key_registry.register("root-agent")


def make_request(workflow_id="wf-a", actions=("text.word_count",), text="one two three"):
    record = DelegationRecord(
        workflow_id=workflow_id,
        parent_agent_id="root-agent",
        agent_id="research-agent",
        task="test",
        allowed_actions=list(actions),
    ).model_dump()
    return ToolRequest(
        workflow_id=workflow_id,
        agent_id="research-agent",
        delegation=sign_delegation(record, "root-agent"),
        action="text.word_count",
        arguments={"text": text},
    )


def codes(findings):
    return {f["code"] for f in findings}


def run_requests(n):
    log = AuditLog()
    gateway = ToolGateway(audit_log=log)
    for _ in range(n):
        request = make_request()
        record_issuance(request.delegation, log)
        gateway.execute(request)
    return log, log.get_workflow("wf-a")


def test_intent_and_outcome_recorded():
    log = AuditLog()
    request = make_request()
    record_issuance(request.delegation, log)
    result = ToolGateway(audit_log=log).execute(request)
    receipts = log.get_workflow("wf-a")

    assert result.status == "executed"
    assert [r["event_type"] for r in receipts] == [
        "delegation_issued", "intent", "authorization_granted", "outcome",
    ]
    assert [r["sequence_no"] for r in receipts] == [1, 2, 3, 4]
    assert receipts[2]["intent_event_id"] == receipts[1]["event_id"]
    assert receipts[3]["intent_event_id"] == receipts[1]["event_id"]
    assert verify_chain(receipts) == []


def test_denied_request_is_still_logged():
    log = AuditLog()
    ToolGateway(audit_log=log).execute(make_request(actions=("llm.generate",)))
    receipts = log.get_workflow("wf-a")

    assert len(receipts) == 2
    assert receipts[1]["status"] == "denied"
    assert receipts[1]["reason_code"] == "ACTION_NOT_ALLOWED"


def test_raw_arguments_are_not_stored():
    log = AuditLog()
    ToolGateway(audit_log=log).execute(make_request(text="very-secret-value"))
    assert "very-secret-value" not in json.dumps(log.get_workflow("wf-a"))


def test_modified_receipt_detected():
    _, receipts = run_requests(1)
    receipts[-1]["status"] = "denied"
    assert "HASH_MISMATCH" in codes(verify_chain(receipts))


def test_modified_receipt_with_recomputed_hash_fails_signature():
    _, receipts = run_requests(1)
    receipts[-1]["status"] = "denied"
    receipts[-1]["event_hash"] = compute_event_hash(receipts[-1])
    assert "SIGNATURE_INVALID" in codes(verify_chain(receipts))


def test_deleted_receipt_detected():
    _, receipts = run_requests(3)
    outcomes = [i for i, receipt in enumerate(receipts) if receipt["event_type"] == "outcome"]
    del receipts[outcomes[1]]
    found = codes(verify_chain(receipts))
    assert {"SEQUENCE_GAP", "CHAIN_BROKEN", "INTENT_WITHOUT_OUTCOME"} <= found


def test_audit_failure_blocks_execution():
    class BrokenLog:
        def append(self, *args, **kwargs):
            raise RuntimeError("audit store down")

    calls = []
    registry = ToolRegistry()
    registry.register("text.word_count", lambda args: calls.append(1) or {})

    result = ToolGateway(registry=registry, audit_log=BrokenLog()).execute(make_request())

    assert result.reason_code == "AUDIT_UNAVAILABLE"
    assert calls == []


def test_intent_without_outcome_detected():
    log = AuditLog()
    log.append(
        "wf-a",
        "intent",
        {"agent_id": "research-agent", "delegation_id": "d1",
         "action": "text.word_count", "request_hash": "x"},
    )
    assert "INTENT_WITHOUT_OUTCOME" in codes(verify_chain(log.get_workflow("wf-a")))


def test_tail_truncation_is_a_known_gap():
    # Removing the newest complete request leaves a valid-looking chain.
    # Closing this gap needs an external commitment of the chain head,
    # which is the job of the blockchain anchoring milestone.
    _, receipts = run_requests(2)
    assert verify_chain(receipts[:4]) == []


def test_research_agent_calls_gateway(monkeypatch):
    class FakeMessage:
        def __init__(self, content):
            self.content = content

    class FakeLLM:
        def invoke(self, prompt):
            if "Decide whether to delegate" in prompt:
                return FakeMessage(
                    '{"delegations":[{"agent":"research-worker","actions":["text.word_count"]}]}'
                )
            return FakeMessage(
                '{"tool_calls":[{"action":"text.word_count","arguments":{"text":"a b c"}}]}'
            )

    for module in (root_mod, research_mod, analysis_mod):
        monkeypatch.setattr(module, "create_llm", lambda settings: FakeLLM())

    result = create_agent_graph().invoke({
        "workflow_id": "wf-wired",
        "user_input": "test",
        "research_output": "",
        "analysis_output": "",
        "response": "",
        "execution_status": "pending",
        "delegations": [],
        "sub_delegations": [],
        "tool_results": [],
    })

    assert [(item["agent_id"], item["status"]) for item in result["tool_results"]] == [
        ("research-agent", "executed"), ("research-worker", "executed"),
    ]
    receipts = audit_log.get_workflow("wf-wired")
    assert [r["event_type"] for r in receipts if r.get("action") != "llm.generate"] == [
        "delegation_issued", "delegation_issued", "delegation_issued",
        "tool_selection", "intent", "authorization_granted", "outcome",
        "delegation_selection", "delegation_issued",
        "tool_selection", "intent", "authorization_granted", "outcome",
        "memory_handoff", "memory_handoff_consumed", "memory_handoff",
        "memory_handoff_consumed", "memory_handoff_consumed",
    ]
    assert len([
        r for r in receipts if r["event_type"] == "intent" and r["action"] == "llm.generate"
    ]) == 6
    assert verify_chain(receipts) == []