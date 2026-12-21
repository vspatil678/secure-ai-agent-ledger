# This structure tracks the execution of each workflow
from typing import TypedDict

class AgentState(TypedDict):
    workflow_id: str
    user_input: str
    response: str
    execution_status: str