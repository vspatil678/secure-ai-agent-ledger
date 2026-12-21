from backend.app.core.config import settings
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway
from llm.factory import create_llm

RESEARCH_AGENT_ID = "research-agent"

gateway = ToolGateway()

def research_agent(state: dict) -> dict:
    delegation = next(
        (d for d in state["delegations"] if d["agent_id"] == RESEARCH_AGENT_ID),
        None,
    )

    tool_results = []
    tool_note = ""

    if delegation is not None:
        result = gateway.execute(
            ToolRequest(
                workflow_id=state["workflow_id"],
                agent_id=RESEARCH_AGENT_ID,
                delegation=delegation,
                action="text.word_count",
                arguments={"text": state["user_input"]},
            )
        )
        tool_results.append(
            {
                "agent_id": RESEARCH_AGENT_ID,
                "action": "text.word_count",
                "status": result.status,
                "reason_code": result.reason_code,
                "output": result.output,
            }
        )
        if result.status == "executed":
            tool_note = (
                f"Tool result: the request contains "
                f"{result.output['word_count']} words."
            )

    llm = create_llm(settings)

    prompt = f"""
    You are the Research Agent in a secure multi-agent system.
    You have no external tools other than the result below, so use only
    your own knowledge. List the key background facts relevant to the
    request as concise bullet points. Say clearly if you are unsure.

    {tool_note}

    Request:
    {state['user_input']}
    """

    output = llm.invoke(prompt)
    return {"research_output": output.content, "tool_results": tool_results}