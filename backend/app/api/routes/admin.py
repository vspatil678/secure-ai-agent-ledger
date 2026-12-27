from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel, Field

from audit.batches import batch_store
from audit.receipts import audit_log
from auth.deps import require_admin
from auth.users import User
from authorization.revocation import revocation_list
from blockchain.anchor_client import get_anchor_client
from blockchain.anchoring import anchor_workflow_safely

router = APIRouter(prefix="/admin", tags=["Admin"])


class RevokeRequest(BaseModel):
    workflow_id: str = Field(min_length=1, max_length=128)
    # A fixed list: receipts are permanent, so no free text or personal data.
    reason: Literal["key_compromise", "task_cancelled", "policy_violation", "other"]


def _seal_and_anchor(workflow_id: str) -> str:
    try:
        batch_store.seal(workflow_id)
        result = anchor_workflow_safely(
            get_anchor_client(), workflow_id, batch_store.get_batches(workflow_id)
        )
        return result["status"]
    except Exception:
        return "pending"


@router.post("/delegations/{delegation_id}/revoke")
def revoke_delegation(
    body: RevokeRequest,
    delegation_id: str = Path(min_length=1, max_length=128),
    admin: User = Depends(require_admin),
):
    issued = [
        r for r in audit_log.get_workflow(body.workflow_id)
        if r.get("event_type") == "delegation_issued" and r.get("delegation_id") == delegation_id
    ]
    if not issued:
        raise HTTPException(status_code=404, detail="No such delegation in this workflow")

    # Revocation first: it is the safe direction, and it is idempotent.
    try:
        revocation_list.revoke(delegation_id)
    except Exception:
        raise HTTPException(
            status_code=503, detail="Revocation could not be stored. Nothing was changed."
        ) from None

    try:
        receipt = audit_log.append(
            body.workflow_id,
            "delegation_revoked",
            {
                "delegation_id": delegation_id,
                "agent_id": issued[0].get("agent_id", ""),
                "revoked_by": admin.username,
                "reason": body.reason,
            },
        )
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="The revocation is in effect, but its audit receipt could not be written. "
            "Repeat this request to record it.",
        ) from None

    return {
        "delegation_id": delegation_id,
        "workflow_id": body.workflow_id,
        "revoked_by": admin.username,
        "receipt_sequence_no": receipt["sequence_no"],
        "anchor_status": _seal_and_anchor(body.workflow_id),
    }