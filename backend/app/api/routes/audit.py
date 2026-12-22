from fastapi import APIRouter, HTTPException
from audit.coverage import verify_delegation_coverage
from audit.receipts import audit_log, verify_chain

router = APIRouter(prefix="/audit", tags=["Audit"])


@router.get("/{workflow_id}/verify")
def verify_workflow(workflow_id: str):
    receipts = audit_log.get_workflow(workflow_id)
    if not receipts:
        raise HTTPException(status_code=404, detail="No receipts for this workflow")

    findings = verify_chain(receipts) + verify_delegation_coverage(receipts)
    return {
        "workflow_id": workflow_id,
        "receipt_count": len(receipts),
        "valid": not findings,
        "findings": findings,
    }