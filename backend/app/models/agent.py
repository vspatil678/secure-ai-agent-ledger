from typing import Literal

from pydantic import BaseModel, Field


class AgentRequest(BaseModel):
    prompt: str = Field(min_length=1)
    llm_provider: Literal["ollama", "gemini"] | None = None


class AgentResponse(BaseModel):
    workflow_id: str
    execution_status: str
    response: str
    delegations: list[dict]
    tool_results: list[dict] = []
    audit_receipts: list[dict] = []
    sub_delegations: list[dict] = []
    batches: list[dict] = []
    anchor_status: str = "disabled"
    anchor_tx_hashes: list[str] = []