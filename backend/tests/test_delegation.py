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
    assert len(result["delegations"]) == 3
    assert {d["agent_id"] for d in result["delegations"]} == {
        "research-agent",
        "analysis-agent",
        "root-agent",
    }
    for d in result["delegations"]:
        assert d["workflow_id"] == "wf-1"
        assert d["parent_agent_id"] == "root-agent"
        assert d["delegation_id"]
        assert all(verify_delegation(d) for d in result["delegations"])


def test_selected_provider_reaches_all_graph_agents(monkeypatch):
    calls = []
    configured = root_mod.settings.model_copy(update={
        "LLM_PROVIDER": "ollama", "GOOGLE_API_KEY": "test-key",
    })
    for name, module in (
        ("research", research_mod), ("analysis", analysis_mod), ("root", root_mod),
    ):
        monkeypatch.setattr(module, "settings", configured)
        monkeypatch.setattr(
            module, "create_llm",
            lambda selected, agent=name: calls.append((agent, selected.LLM_PROVIDER)) or FakeLLM(),
        )

    graph = create_agent_graph()
    for provider in ("gemini", "ollama"):
        result = graph.invoke({
            "workflow_id": f"wf-provider-{provider}",
            "llm_provider": provider,
            "user_input": "test",
            "research_output": "",
            "analysis_output": "",
            "response": "",
            "execution_status": "pending",
            "delegations": [],
            "sub_delegations": [],
            "tool_results": [],
        })
        assert result["execution_status"] == "completed"
        assert calls[-3:] == [
            ("research", provider), ("analysis", provider), ("root", provider),
        ]
    assert configured.LLM_PROVIDER == "ollama"