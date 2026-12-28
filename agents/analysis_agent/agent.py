from backend.app.core.config import settings
from llm.factory import create_llm, settings_for_provider
from gateway.model import delegated_model
from agents.orchestration.memory_guard import record_handoff, verify_handoff

ANALYSIS_AGENT_ID = "analysis-agent"


def analysis_agent(state: dict) -> dict:
    verify_handoff(state["workflow_id"], "research_output", state["research_output"])
    selected = settings_for_provider(settings, state.get("llm_provider"))
    llm = delegated_model(state, ANALYSIS_AGENT_ID, create_llm(selected), selected)

    prompt = f"""
    You are the Analysis Agent in a secure multi-agent system.
    Analyze the research notes below for the given request.
    Identify key insights, risks, and any statements that look
    inaccurate or unsupported.

    Request:
    {state['user_input']}

    Research notes:
    {state['research_output']}
    """

    result = llm.invoke(prompt)
    record_handoff(state["workflow_id"], "analysis_output", result.content)
    return {"analysis_output": result.content}
