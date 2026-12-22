from authorization.identity import key_registry
from authorization.issuance import DelegationRecordingError, issue_and_record_child
from backend.app.core.config import settings
from gateway.models import ToolRequest, ToolResult
from gateway.secure_gateway import ToolGateway
from llm.factory import create_llm

RESEARCH_AGENT_ID = "research-agent"
RESEARCH_WORKER_ID = "research-worker"

key_registry.register(RESEARCH_AGENT_ID)
key_registry.register(RESEARCH_WORKER_ID)

gateway = ToolGateway()


def _summary(agent_id: str, result: ToolResult) -> dict:
    return {
        "agent_id": agent_id,
        "action": "text.word_count",
        "status": result.status,
        "reason_code": result.reason_code,
        "output": result.output,
    }


def research_agent(state: dict) -> dict:
    delegation = next(
        (d for d in state["delegations"] if d["agent_id"] == RESEARCH_AGENT_ID),
        None,
    )

    tool_results: list[dict] = []
    sub_delegations: list[dict] = []
    tool_note = ""

    if delegation is not None:
        # 1. Direct tool call under the root-issued delegation
        result = gateway.execute(
            ToolRequest(
                workflow_id=state["workflow_id"],
                agent_id=RESEARCH_AGENT_ID,
                delegation=delegation,
                action="text.word_count",
                arguments={"text": state["user_input"]},
            )
        )
        tool_results.append(_summary(RESEARCH_AGENT_ID, result))
        if result.status == "executed":
            tool_note = (
                f"Tool result: the request contains "
                f"{result.output['word_count']} words."
            )

        # 2. Sub-delegate a narrower grant to a worker, then call through the chain.
        # The worker's task is a placeholder that exercises the delegation chain.
        try:
            child = issue_and_record_child(
                parent=delegation,
                issuer_id=RESEARCH_AGENT_ID,
                child_agent_id=RESEARCH_WORKER_ID,
                task="Count words in the user request",
                allowed_actions=["text.word_count"],
            )
        except (ValueError, DelegationRecordingError):
            tool_results.append(
                {
                    "agent_id": RESEARCH_WORKER_ID,
                    "action": "text.word_count",
                    "status": "error",
                    "reason_code": "SUB_DELEGATION_FAILED",
                    "output": {},
                }
            )
        else:
            sub_delegations.append(child)
            worker_result = gateway.execute(
                ToolRequest(
                    workflow_id=state["workflow_id"],
                    agent_id=RESEARCH_WORKER_ID,
                    delegation=child,
                    delegation_chain=[delegation],
                    action="text.word_count",
                    arguments={"text": state["user_input"]},
                )
            )
            tool_results.append(_summary(RESEARCH_WORKER_ID, worker_result))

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
    return {
        "research_output": output.content,
        "tool_results": tool_results,
        "sub_delegations": sub_delegations,
    }