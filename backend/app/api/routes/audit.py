from fastapi import APIRouter, HTTPException

from audit.batches import batch_store
from audit.receipts import audit_log
from audit.verifier import verify_all

router = APIRouter(prefix="/audit", tags=["Audit"])


@router.get("/{workflow_id}/verify")
def verify_workflow(workflow_id: str):
    receipts = audit_log.get_workflow(workflow_id)
    if not receipts:
        raise HTTPException(status_code=404, detail="No receipts for this workflow")

    batches = batch_store.get_batches(workflow_id)
    findings = verify_all(receipts, batches)
    sealed_through = batches[-1]["last_seq"] if batches else 0
    return {
        "workflow_id": workflow_id,
        "receipt_count": len(receipts),
        "batch_count": len(batches),
        "sealed_through_seq": sealed_through,
        "unsealed_receipts": sum(1 for r in receipts if r["sequence_no"] > sealed_through),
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