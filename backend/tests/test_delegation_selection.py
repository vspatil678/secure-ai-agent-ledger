import json
from uuid import uuid4

import agents.delegation_flow as flow_mod
import agents.research_agent.agent as research_mod
import agents.root_agent.agent as root_mod
from agents.delegation_selection import (
    DELEGATED_TASK, MAX_ACTIONS, MAX_DELEGATIONS, parse_delegations,
)
from audit.coverage import verify_delegation_coverage
from audit.receipts import audit_log, verify_chain
from authorization.crypto import sha256_hex
from authorization.issuance import DelegationRecordingError

NO_TOOLS = '{"tool_calls": []}'


class Msg:
    def __init__(self, content):
        self.content = content


class RoutedLLM:
    """Answers each kind of prompt with a scripted reply."""

    def __init__(self, tool_output, delegation_output):
        self.tool_output = tool_output
        self.delegation_output = delegation_output

    def invoke(self, prompt):
        if "Decide which tools" in prompt:
            return Msg(self.tool_output)
        if "Decide whether to delegate" in prompt:
            return Msg(self.delegation_output)
        return Msg("research notes")


def tool_calls(*items):
    return json.dumps({"tool_calls": [{"action": a, "arguments": args} for a, args in items]})


def delegations(*items):
    return json.dumps({"delegations": [{"agent": a, "actions": acts} for a, acts in items]})


def run_research(monkeypatch, tool_output, delegation_output, user_input="test"):
    wf = f"wf-del-{uuid4()}"
    llm = RoutedLLM(tool_output, delegation_output)
    monkeypatch.setattr(research_mod, "create_llm", lambda settings: llm)
    state = {"workflow_id": wf, "user_input": user_input, "delegations": []}
    state["delegations"] = root_mod.root_plan(state)["delegations"]
    return wf, research_mod.research_agent(state)


def types(wf):
    return [
        r["event_type"] for r in audit_log.get_workflow(wf)
        if r.get("action") != "llm.generate"
    ]


def of_type(wf, event_type):
    return [r for r in audit_log.get_workflow(wf) if r["event_type"] == event_type]


def clean(wf):
    receipts = audit_log.get_workflow(wf)
    return verify_chain(receipts) == [] and verify_delegation_coverage(receipts) == []


# ---------------------------------------------------------------- parser
def test_clean_json_parses():
    s = parse_delegations(delegations(("research-worker", ["text.word_count"])))
    assert s.status == "ok"
    assert [(p.agent, p.actions) for p in s.proposals] == [("research-worker", ["text.word_count"])]


def test_fenced_and_prose_wrapped_json_parses():
    body = delegations(("research-worker", ["text.word_count"]))
    assert parse_delegations("```json\n" + body + "\n```").status == "ok"
    assert parse_delegations("Sure! " + body + " Done.").status == "ok"


def test_garbage_is_unparseable():
    for raw in ("I will do it myself.", "", None, '{"answer": 1}', '{"delegations": "x"}'):
        assert parse_delegations(raw).status == "unparseable"


def test_empty_list_means_no_delegations():
    s = parse_delegations('{"delegations": []}')
    assert (s.status, s.proposals, s.proposed_count) == ("no_delegations", [], 0)


def test_invalid_items_are_dropped_and_counted():
    raw = json.dumps({"delegations": [
        7,
        {"agent": "Bad Name!", "actions": ["text.word_count"]},
        {"agent": "research-worker", "actions": "text.word_count"},
        {"agent": "research-worker", "actions": []},
        {"agent": "research-worker", "actions": ["rm -rf /"]},
        {"agent": "research-worker", "actions": ["text.word_count"]},
    ]})
    s = parse_delegations(raw)
    assert len(s.proposals) == 1
    assert (s.proposed_count, s.dropped_count) == (6, 5)


def test_too_many_actions_dropped():
    many = [f"tool.a{i}" for i in range(MAX_ACTIONS + 1)]
    s = parse_delegations(delegations(("research-worker", many)))
    assert (s.proposals, s.dropped_count) == ([], 1)


def test_duplicate_agent_dropped_and_actions_deduplicated():
    raw = delegations(
        ("research-worker", ["text.word_count", "text.word_count"]),
        ("research-worker", ["llm.generate"]),
    )
    s = parse_delegations(raw)
    assert [p.actions for p in s.proposals] == [["text.word_count"]]
    assert s.dropped_count == 1


def test_delegation_cap():
    raw = delegations(*[(f"worker-{i}", ["text.word_count"]) for i in range(MAX_DELEGATIONS + 1)])
    s = parse_delegations(raw)
    assert len(s.proposals) == MAX_DELEGATIONS
    assert s.dropped_count == 1


def test_list_content_from_provider_is_handled():
    parts = [{"type": "text", "text": '{"delegations": []}'}]
    assert parse_delegations(parts).status == "no_delegations"


def test_output_is_hashed():
    raw = delegations(("research-worker", ["text.word_count"]))
    assert parse_delegations(raw).output_hash == sha256_hex(raw.encode())


# ----------------------------------------------------------------- agent
def test_narrower_delegation_runs_through_the_chain(monkeypatch):
    wf, result = run_research(
        monkeypatch,
        tool_calls(("text.word_count", {"text": "a b c"})),
        delegations(("research-worker", ["text.word_count"])),
    )
    assert len(result["sub_delegations"]) == 1
    assert result["sub_delegations"][0]["agent_id"] == "research-worker"
    assert [(t["agent_id"], t["status"]) for t in result["tool_results"]] == [
        ("research-agent", "executed"), ("research-worker", "executed"),
    ]
    assert types(wf) == [
        "delegation_issued", "delegation_issued", "delegation_issued",
        "tool_selection", "intent", "authorization_granted", "outcome",
        "delegation_selection", "delegation_issued",
        "tool_selection", "intent", "authorization_granted", "outcome", "memory_handoff",
    ]
    assert clean(wf)


def test_escalation_is_refused_and_logged(monkeypatch):
    wf, result = run_research(
        monkeypatch, NO_TOOLS, delegations(("research-worker", ["text.char_count"]))
    )
    refused = of_type(wf, "delegation_refused")

    assert result["sub_delegations"] == []
    assert len(refused) == 1
    assert refused[0]["reason_code"] == "PRIVILEGE_ESCALATION"
    assert refused[0]["target_agent"] == "research-worker"
    assert refused[0]["requested_actions"] == ["text.char_count"]
    assert [(t["action"], t["status"], t["reason_code"]) for t in result["tool_results"]] == [
        ("delegate", "denied", "PRIVILEGE_ESCALATION")
    ]
    assert types(wf) == [
        "delegation_issued", "delegation_issued", "delegation_issued",
        "tool_selection", "delegation_selection", "delegation_refused", "memory_handoff",
    ]
    assert clean(wf)


def test_mixed_request_is_refused_wholesale(monkeypatch):
    wf, result = run_research(
        monkeypatch, NO_TOOLS,
        delegations(("research-worker", ["text.word_count", "text.char_count"])),
    )
    assert result["sub_delegations"] == []  # not trimmed to the permitted part
    assert of_type(wf, "delegation_refused")[0]["reason_code"] == "PRIVILEGE_ESCALATION"


def test_unknown_delegate_is_refused(monkeypatch):
    wf, result = run_research(
        monkeypatch, NO_TOOLS, delegations(("root-agent", ["text.word_count"]))
    )
    assert result["sub_delegations"] == []
    assert of_type(wf, "delegation_refused")[0]["reason_code"] == "UNKNOWN_DELEGATE"


def test_unparseable_delegation_creates_nothing(monkeypatch):
    wf, result = run_research(monkeypatch, NO_TOOLS, "I will do it myself.")
    assert result["sub_delegations"] == []
    assert of_type(wf, "delegation_selection")[0]["selection_status"] == "unparseable"


def test_unrecorded_selection_creates_no_delegation(monkeypatch):
    class BrokenLog:
        def append(self, *args, **kwargs):
            raise RuntimeError("audit store down")

    monkeypatch.setattr(research_mod, "audit_log", BrokenLog())
    wf, result = run_research(
        monkeypatch, NO_TOOLS, delegations(("research-worker", ["text.word_count"]))
    )
    assert result["sub_delegations"] == []
    assert types(wf) == ["delegation_issued", "delegation_issued", "delegation_issued", "memory_handoff"]


def test_issuance_recording_failure_is_refused(monkeypatch):
    def broken(*args, **kwargs):
        raise DelegationRecordingError("could not record")

    monkeypatch.setattr(flow_mod, "issue_and_record_child", broken)
    wf, result = run_research(
        monkeypatch, NO_TOOLS, delegations(("research-worker", ["text.word_count"]))
    )
    assert result["sub_delegations"] == []
    assert of_type(wf, "delegation_refused")[0]["reason_code"] == "AUDIT_UNAVAILABLE"


def test_worker_without_tools_gets_no_tool_selection(monkeypatch):
    wf, result = run_research(
        monkeypatch,
        tool_calls(("text.word_count", {"text": "a b"})),
        delegations(("research-worker", ["llm.generate"])),
    )
    assert len(result["sub_delegations"]) == 1
    assert types(wf) == [
        "delegation_issued", "delegation_issued", "delegation_issued",
        "tool_selection", "intent", "authorization_granted", "outcome",
        "delegation_selection", "delegation_issued", "memory_handoff",
    ]
    assert [t["agent_id"] for t in result["tool_results"]] == ["research-agent"]


def test_model_authored_task_text_is_ignored(monkeypatch):
    raw = json.dumps({"delegations": [
        {"agent": "research-worker", "actions": ["text.word_count"], "task": "secret-task-xyz"}
    ]})
    wf, result = run_research(monkeypatch, NO_TOOLS, raw)

    assert result["sub_delegations"][0]["task"] == DELEGATED_TASK
    assert "secret-task-xyz" not in json.dumps(result["sub_delegations"])
    assert "secret-task-xyz" not in json.dumps(audit_log.get_workflow(wf))


def test_worker_cannot_use_a_tool_it_was_not_given(monkeypatch):
    wf, result = run_research(
        monkeypatch,
        tool_calls(("text.char_count", {"text": "abc"})),
        delegations(("research-worker", ["text.word_count"])),
    )
    assert [(t["agent_id"], t["status"], t["reason_code"]) for t in result["tool_results"]] == [
        ("research-agent", "denied", "ACTION_NOT_ALLOWED"),
        ("research-worker", "denied", "ACTION_NOT_ALLOWED"),
    ]
    assert clean(wf)