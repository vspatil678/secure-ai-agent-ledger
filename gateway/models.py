from typing import Literal

from pydantic import BaseModel, Field


class ToolRequest(BaseModel):
    workflow_id: str
    agent_id: str
    delegation: dict
    action: str
    arguments: dict = Field(default_factory=dict)


class ToolResult(BaseModel):
    status: Literal["executed", "denied", "error"]
    reason_code: str = "OK"
    output: dict = Field(default_factory=dict)