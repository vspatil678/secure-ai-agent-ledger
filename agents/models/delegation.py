from datetime import datetime, timezone
from uuid import uuid4

from pydantic import BaseModel, Field


class DelegationRecord(BaseModel):
    delegation_id: str = Field(default_factory=lambda: str(uuid4()))
    workflow_id: str
    parent_agent_id: str
    agent_id: str
    task: str
    allowed_actions: list[str]
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    signer_id: str = ""
    signature: str = ""