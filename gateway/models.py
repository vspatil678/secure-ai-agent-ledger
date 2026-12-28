from typing import Literal
from uuid import uuid4
from pydantic import BaseModel, Field


class ModelGatewayError(Exception):
    """A model call could not be authorized or safely observed."""


class ToolRequest(BaseModel):
    workflow_id: str
    request_id: str = Field(default_factory=lambda: str(uuid4()))
    agent_id: str
    delegation: dict
    delegation_chain: list[dict] = Field(default_factory=list)
    action: str
    arguments: dict = Field(default_factory=dict)


class ToolResult(BaseModel):
    status: Literal["executed", "denied", "error"]
    reason_code: str = "OK"
    output: dict = Field(default_factory=dict)
    observation: dict | None = None