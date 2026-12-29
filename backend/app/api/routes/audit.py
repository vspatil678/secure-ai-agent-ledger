from pydantic import BaseModel, Field
from audit.lifecycle import lifecycle_summary
from audit.anchor_verify import unanchored_batches, verify_anchors
from audit.batches import batch_store
from audit.receipts import audit_log, verify_chain
from audit.verifier import verify_all
from blockchain.anchor_client import get_anchor_client
from blockchain.anchoring import fetch_anchors
from fastapi import APIRouter, Depends, HTTPException
from auth.deps import require_viewer
from audit.system import SYSTEM_PREFIX
from auth.users import User
from backend.app.core.config import settings
from verification.client import VerifierClient, VerifierError

def guard_workflow(workflow_id: str, user: User = Depends(require_viewer)) -> User:
    """Viewers can read workflow evidence. System chains (sign-ins) are admin-only."""
    if workflow_id.startswith(SYSTEM_PREFIX) and user.role != "admin":
        raise HTTPException(status_code=403, detail="Insufficient role")
    return user

router = APIRouter(prefix="/audit", tags=["Audit"], dependencies=[Depends(guard_workflow)])

MAX_BUNDLE_RECEIPTS = 5000


class BundleRequest(BaseModel):
    receipts: list[dict] = Field(max_length=MAX_BUNDLE_RECEIPTS)


def _codes(findings: list[dict]) -> list[str]:
    return sorted({f["code"] for f in findings})


def _independent_check(workflow_id: str, receipts: list[dict], batches: list[dict]) -> dict:
    try:
        result = VerifierClient(settings.VERIFIER_URL, settings.VERIFIER_API_TOKEN).verify(
            workflow_id, receipts, batches
        )
        if settings.CHECKPOINT_URL and result["checkpoint_status"] == "not_checked":
            raise VerifierError("Independent checkpoint verification is disabled")
        if settings.REQUIRE_COMPLETE_EVIDENCE and (
            result["anchor_status"] != "checked"
            or result["independent_authority"] not in {"checked", "not_applicable"}
            or result["checkpoint_status"] not in {"checked", "not_applicable"}
            or result.get("checkpoint_count") != len(receipts)
            or any(r.get("checkpoint_version") != 1 for r in receipts)
            or result.get("unsealed_receipts") != 0
            or result.get("anchored_batches") != len(batches)
            or result.get("unanchored_batches")
        ):
            raise VerifierError("Required independent verification coverage is incomplete")
        return result
    except VerifierError:
        raise HTTPException(status_code=503, detail="Independent verification unavailable") from None


def _load_context(workflow_id: str) -> dict:
    """Stored batches and on-chain anchors: the reference data for any verification."""
    batches = batch_store.get_batches(workflow_id)
    anchors: list[dict] = []
    anchor_status = "disabled"
    anchor_findings: list[dict] = []
    try:
        client = get_anchor_client()
        if client is not None:
            anchors = fetch_anchors(client, workflow_id)
            anchor_status = "checked"
    except Exception:
        anchors, anchor_status = [], "unavailable"
        anchor_findings = [{"code": "ANCHOR_CHECK_UNAVAILABLE"}]
    return {
        "batches": batches,
        "anchors": anchors,
        "anchor_status": anchor_status,
        "anchor_findings": anchor_findings,
    }


def _report(workflow_id: str, receipts: list[dict], ctx: dict) -> dict:
    batches, anchors = ctx["batches"], ctx["anchors"]

    l1 = verify_chain(receipts)
    l2 = verify_all(receipts, batches)  # includes L1, delegation coverage and batches
    l3 = list(l2)
    if ctx["anchor_status"] == "checked":
        l3 += verify_anchors(receipts, batches, anchors)
    independent = _independent_check(workflow_id, receipts, batches)
    findings = ctx["anchor_findings"] + l3
    if independent is not None:
        findings += [f for f in independent["findings"] if f not in findings]

    coverage_complete = (
        independent is not None
        and independent["anchor_status"] == "checked"
        and independent["independent_authority"] in {"checked", "not_applicable"}
        and independent["checkpoint_status"] in {"checked", "not_applicable"}
        and independent.get("checkpoint_count") == len(receipts)
        and ctx["anchor_status"] == "checked"
        and not unanchored_batches(batches, anchors)
        and sum(b["last_seq"] - b["first_seq"] + 1 for b in batches) == len(receipts)
    )

    sealed_through = batches[-1]["last_seq"] if batches else 0
    return {
        "workflow_id": workflow_id,
        "receipt_count": len(receipts),
        "batch_count": len(batches),
        "sealed_through_seq": sealed_through,
        "unsealed_receipts": sum(
            1
            for r in receipts
            if isinstance(r.get("sequence_no"), int) and r["sequence_no"] > sealed_through
        ),
        "anchor_status": ctx["anchor_status"],
        "independent_verification": "checked" if independent is not None else "not_checked",
        "independent_authority": independent["independent_authority"] if independent is not None else "not_checked",
        "independent_checkpoint_status": independent["checkpoint_status"] if independent is not None else "not_checked",
        "independent_checkpoint_count": independent.get("checkpoint_count") if independent is not None else None,
        "independent_anchor_status": independent["anchor_status"] if independent is not None else "not_checked",
        "independent_anchored_batches": independent.get("anchored_batches") if independent is not None else None,
        "independent_observed_operations": independent.get("observed_operations") if independent is not None else None,
        "anchored_batches": len(anchors),
        "anchored_through_seq": anchors[-1]["last_seq"] if anchors else 0,
        "unanchored_batches": unanchored_batches(batches, anchors),
        "valid": not findings,
        "coverage_complete": coverage_complete,
        "lifecycle": lifecycle_summary(receipts),
        "findings": findings,
        "layers": {"L1": _codes(l1), "L2": _codes(l2), "L3": _codes(findings)},
    }


@router.get("/{workflow_id}/receipts")
def list_receipts(workflow_id: str):
    return {"workflow_id": workflow_id, "receipts": audit_log.get_workflow(workflow_id)}


@router.get("/{workflow_id}/verify")
def verify_workflow(workflow_id: str):
    receipts = audit_log.get_workflow(workflow_id)
    ctx = _load_context(workflow_id)
    if not receipts and not ctx["batches"] and not ctx["anchors"]:
        report = _report(workflow_id, receipts, ctx)
        if (
            not report["independent_observed_operations"]
            and not report["independent_anchored_batches"]
            and not report["independent_checkpoint_count"]
        ):
            raise HTTPException(status_code=404, detail="No receipts for this workflow")
        return report
    return _report(workflow_id, receipts, ctx)


@router.post("/{workflow_id}/verify-bundle")
def verify_bundle(workflow_id: str, bundle: BundleRequest):
    """Verify a SUPPLIED copy of the receipts against the stored batches and
    on-chain anchors. Nothing is stored or changed."""
    ctx = _load_context(workflow_id)
    if not ctx["batches"] and not ctx["anchors"]:
        raise HTTPException(
            status_code=404, detail="Unknown workflow: nothing stored to verify against"
        )
    try:
        return _report(workflow_id, bundle.receipts, ctx)
    except Exception:
        raise HTTPException(status_code=422, detail="Malformed receipt bundle") from None


@router.get("/{workflow_id}/batches")
def list_batches(workflow_id: str):
    return {"workflow_id": workflow_id, "batches": batch_store.get_batches(workflow_id)}


@router.get("/{workflow_id}/proof/{sequence_no}")
def get_proof(workflow_id: str, sequence_no: int):
    result = batch_store.prove(workflow_id, sequence_no)
    if result is None:
        raise HTTPException(status_code=404, detail="Receipt is not covered by a sealed batch")
    return result