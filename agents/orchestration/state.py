import operator
from typing import Annotated, NotRequired, TypedDict


class AgentState(TypedDict):
    workflow_id: str
    llm_provider: NotRequired[str]
    memory_ids: NotRequired[list[str]]
    user_input: str
    research_output: str
    analysis_output: str
    response: str
    execution_status: str
    delegations: Annotated[list[dict], operator.add] # Annotated[..., operator.add] tells LangGraph to append to delegations instead of overwriting it.
    tool_results: Annotated[list[dict], operator.add]
    sub_delegations: Annotated[list[dict], operator.add]