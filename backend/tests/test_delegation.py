import agents.analysis_agent.agent as analysis_mod
import agents.research_agent.agent as research_mod
import agents.root_agent.agent as root_mod
from agents.orchestration.graph import create_agent_graph
from authorization.delegation_signing import verify_delegation


class FakeMessage:
    def __init__(self, content):
        self.content = content


class FakeLLM:
    def invoke(self, prompt):
        return FakeMessage("stub output")


def test_delegation_flow(monkeypatch):
    for module in (root_mod, research_mod, analysis_mod):
        monkeypatch.setattr(module, "create_llm", lambda settings: FakeLLM())

    result = create_agent_graph().invoke({
        "workflow_id": "wf-1",
        "user_input": "test",
        "research_output": "",
        "analysis_output": "",
        "response": "",
        "execution_status": "pending",
        "delegations": [],
        "sub_delegations": [],
    })

    assert result["execution_status"] == "completed"
    assert len(result["delegations"]) == 2
    assert {d["agent_id"] for d in result["delegations"]} == {
        "research-agent",
        "analysis-agent",
    }
    for d in result["delegations"]:
        assert d["workflow_id"] == "wf-1"
        assert d["parent_agent_id"] == "root-agent"
        assert d["delegation_id"]
        assert all(verify_delegation(d) for d in result["delegations"])