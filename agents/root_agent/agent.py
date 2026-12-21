from agents.analysis_agent.agent import ANALYSIS_AGENT_ID
from agents.models.delegation import DelegationRecord
from agents.research_agent.agent import RESEARCH_AGENT_ID
from backend.app.core.config import settings
from llm.factory import create_llm

ROOT_AGENT_ID = "root-agent"

def root_plan(state: dict) -> dict:
    workflow_id = state["workflow_id"]

    research = DelegationRecord(
        workflow_id=workflow_id,
        parent_agent_id=ROOT_AGENT_ID,
        agent_id=RESEARCH_AGENT_ID,
        task="Gather background facts for the user request",
        allowed_actions=["llm.generate"],
    )
    analysis = DelegationRecord(
        workflow_id=workflow_id,
        parent_agent_id=ROOT_AGENT_ID,
        agent_id=ANALYSIS_AGENT_ID,
        task="Analyze the research notes",
        allowed_actions=["llm.generate"],
    )

    return {
        "delegations": [research.model_dump(), analysis.model_dump()],
        "execution_status": "running",
    }


def root_finalize(state: dict) -> dict:
    llm = create_llm(settings)

    prompt = f"""
    You are the Root AI Agent. Write a clear, accurate final answer
    to the user request using the research and analysis below.
    Correct any claims the analysis flagged as inaccurate.

    User request:
    {state['user_input']}

    Research notes:
    {state['research_output']}

    Analysis:
    {state['analysis_output']}
    """

    result = llm.invoke(prompt)
    return {"response": result.content, "execution_status": "completed"}