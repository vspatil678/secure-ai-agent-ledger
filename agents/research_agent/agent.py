from backend.app.core.config import settings
from llm.factory import create_llm

RESEARCH_AGENT_ID = "research-agent"

def research_agent(state: dict) -> dict:
    llm = create_llm(settings)

    prompt = f"""
    You are the Research Agent in a secure multi-agent system.
    You have no external tools, so use only your own knowledge.
    List the key background facts relevant to the request below
    as concise bullet points. Say clearly if you are unsure.

    Request:
    {state['user_input']}
    """

    result = llm.invoke(prompt)
    return {"research_output": result.content}