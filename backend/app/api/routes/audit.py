from fastapi import APIRouter, HTTPException

from audit.anchor_verify import unanchored_batches, verify_anchors
from audit.batches import batch_store
from audit.receipts import audit_log
from audit.verifier import verify_all
from blockchain.anchor_client import get_anchor_client
from blockchain.anchoring import fetch_anchors

router = APIRouter(prefix="/audit", tags=["Audit"])


@router.get("/{workflow_id}/verify")
def verify_workflow(workflow_id: str):
    receipts = audit_log.get_workflow(workflow_id)
    batches = batch_store.get_batches(workflow_id)

    findings: list[dict] = []
    anchors: list[dict] = []
    anchor_status = "disabled"

    client = get_anchor_client()
    if client is not None:
        try:
            anchors = fetch_anchors(client, workflow_id)
            anchor_status = "checked"
        except Exception:
            anchor_status = "unavailable"
            findings.append({"code": "ANCHOR_CHECK_UNAVAILABLE"})

    if not receipts and not anchors:
        raise HTTPException(status_code=404, detail="No receipts for this workflow")

    findings += verify_all(receipts, batches)
    if anchor_status == "checked":
        findings += verify_anchors(receipts, batches, anchors)

    sealed_through = batches[-1]["last_seq"] if batches else 0
    return {
        "workflow_id": workflow_id,
        "receipt_count": len(receipts),
        "batch_count": len(batches),
        "sealed_through_seq": sealed_through,
        "unsealed_receipts": sum(1 for r in receipts if r["sequence_no"] > sealed_through),
        "anchor_status": anchor_status,
        "anchored_batches": len(anchors),
        "anchored_through_seq": anchors[-1]["last_seq"] if anchors else 0,
        "unanchored_batches": unanchored_batches(batches, anchors),
        "valid": not findings,
        "findings": findings,
    }


@router.get("/{workflow_id}/batches")
def list_batches(workflow_id: str):
    return {"workflow_id": workflow_id, "batches": batch_store.get_batches(workflow_id)}


@router.get("/{workflow_id}/proof/{sequence_no}")
def get_proof(workflow_id: str, sequence_no: int):
    result = batch_store.prove(workflow_id, sequence_no)
    if result is None:
        raise HTTPException(status_code=404, detail="Receipt is not covered by a sealed batch")
    return result