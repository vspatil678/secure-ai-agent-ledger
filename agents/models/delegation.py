from datetime import datetime, timedelta, timezone
from uuid import uuid4

from pydantic import BaseModel, Field

DEFAULT_TTL_MINUTES = 15


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_expiry() -> str:
    return (
        datetime.now(timezone.utc) + timedelta(minutes=DEFAULT_TTL_MINUTES)
    ).isoformat()


class DelegationRecord(BaseModel):
    delegation_id: str = Field(default_factory=lambda: str(uuid4()))
    workflow_id: str
    parent_agent_id: str
    agent_id: str
    task: str
    allowed_actions: list[str]
    timestamp_utc: str = Field(default_factory=_now_iso)
    expires_at_utc: str = Field(default_factory=_default_expiry)
    parent_delegation_id: str = ""
    signer_id: str = ""
    signature: str = ""