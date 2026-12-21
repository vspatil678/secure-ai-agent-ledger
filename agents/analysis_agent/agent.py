from backend.app.core.config import settings
from llm.factory import create_llm

ANALYSIS_AGENT_ID = "analysis-agent"


def analysis_agent(state: dict) -> dict:
    llm = create_llm(settings)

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
    return {"analysis_output": result.content}
