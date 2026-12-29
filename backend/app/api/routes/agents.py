from uuid import uuid4
import logging
import psycopg

from fastapi import APIRouter, Depends, HTTPException
from audit.lifecycle import LIFECYCLE_VERSION
from agents.orchestration.graph import create_agent_graph
from agents.orchestration.memory_guard import MemoryGuardError
from agents.orchestration.persistent_memory import get_memory_service, PersistentMemoryError
from audit.batches import batch_store
from audit.receipts import audit_log
from auth.deps import require_operator
from auth.users import User
from authorization.crypto import sha256_hex
from backend.app.core.config import settings
from backend.app.models.agent import AgentRequest, AgentResponse
from blockchain.anchor_client import get_anchor_client
from blockchain.anchoring import anchor_workflow_safely
from llm.factory import llm_identity, settings_for_provider
from verification.client import VerifierClient, VerifierError
from observation.client import ObserverError

router = APIRouter(prefix="/agents", tags=["Agents"], dependencies=[Depends(require_operator)])

workflow = create_agent_graph()
logger = logging.getLogger(__name__)


@router.post("/execute", response_model=AgentResponse)
def execute_agent(request: AgentRequest, user: User = Depends(require_operator)):
    if request.memory_ids or request.remember_outputs:
        if not settings.MEMORY_ENABLED:
            raise HTTPException(status_code=503, detail="Persistent memory is disabled")
        if len(set(request.memory_ids)) != len(request.memory_ids):
            raise HTTPException(status_code=422, detail="Memory IDs must be distinct")
    if settings.REQUIRE_COMPLETE_EVIDENCE:
        try:
            VerifierClient(
                settings.VERIFIER_URL, settings.VERIFIER_API_TOKEN,
            ).require_complete_capabilities()
        except VerifierError:
            logger.exception("Required independent verifier checks unavailable")
            raise HTTPException(status_code=503, detail="Required independent verifier checks unavailable") from None
    try:
        selected_settings = settings_for_provider(settings, request.llm_provider)
    except ValueError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None

    workflow_id = str(uuid4())

    # The start receipt comes first. If it can't be written, nothing runs.
    try:
        audit_log.append(
            workflow_id,
            "workflow_started",
            {
                "initiated_by": user.username,
                "initiator_role": user.role,
                "prompt_hash": sha256_hex(request.prompt.encode("utf-8")),
                "prompt_chars": len(request.prompt),
                "lifecycle_version": LIFECYCLE_VERSION,
                "memory_ids": [str(value) for value in request.memory_ids],
                "remember_outputs": request.remember_outputs,
                **llm_identity(selected_settings),
            },
        )
    except Exception:
        raise HTTPException(
            status_code=503, detail="The audit log is unavailable, so the task was not started."
        ) from None

    initial_state = {
        "workflow_id": workflow_id,
        "llm_provider": selected_settings.LLM_PROVIDER,
        "memory_ids": [str(value) for value in request.memory_ids],
        "user_input": request.prompt,
        "research_output": "",
        "analysis_output": "",
        "response": "",
        "execution_status": "pending",
        "delegations": [],
        "tool_results": [],
        "sub_delegations": [],
    }

    memory_blocked = False
    try:
        result = workflow.invoke(initial_state)
        status = "completed" if result.get("execution_status") == "completed" else "failed"
        error_type = ""
    except (MemoryGuardError, PersistentMemoryError) as exc:
        result, status, error_type = None, "failed", type(exc).__name__
        memory_blocked = True
        logger.warning("Workflow %s blocked: %s", workflow_id, exc)
        if isinstance(exc, PersistentMemoryError):
            audit_log.append(workflow_id, "persistent_memory_blocked", {
                "reason_code": "PERSISTENT_MEMORY_REJECTED",
                "memory_ids": [str(value) for value in request.memory_ids],
            })
    except Exception as exc:
        # Only the exception class name is recorded, never its message.
        logger.error("Workflow %s failed (%s)", workflow_id, type(exc).__name__)
        result, status, error_type = None, "failed", type(exc).__name__

    try:
        audit_log.append(
            workflow_id,
            "workflow_finished",
            {"status": status, "error_type": error_type},
        )
    except Exception:
        raise HTTPException(
            status_code=503,
            detail=(
                "The task ran, but its completion could not be recorded. "
                f"Workflow {workflow_id} will show as unfinished."
            ),
        ) from None

    batch_store.seal(workflow_id)
    anchor_result = anchor_workflow_safely(
        get_anchor_client(), workflow_id, batch_store.get_batches(workflow_id)
    )

    if result is None:
        if memory_blocked:
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "MEMORY_GUARD_BLOCKED",
                    "workflow_id": workflow_id,
                    "message": f"Workflow {workflow_id} was blocked by the memory guard. Review its findings.",
                },
            )

        raise HTTPException(
            status_code=500,
            detail=f"The task failed. Workflow {workflow_id} records the failure.",
        )

    if settings.REQUIRE_COMPLETE_EVIDENCE:
        from backend.app.api.routes.audit import _load_context, _report

        try:
            report = _report(workflow_id, audit_log.get_workflow(workflow_id), _load_context(workflow_id))
        except HTTPException as exc:
            logger.warning("Final independent verification unavailable for workflow %s", workflow_id)
            raise HTTPException(status_code=exc.status_code, detail={
                "code": "VERIFICATION_UNAVAILABLE", "workflow_id": workflow_id,
                "message": (
                    f"Workflow {workflow_id} ran, but required verification is unavailable. "
                    "Review its evidence before retrying any action."
                ),
            }) from None
        if not report["valid"] or not report["coverage_complete"]:
            raise HTTPException(status_code=409, detail={
                "code": "VERIFICATION_FAILED", "workflow_id": workflow_id,
                "message": f"Workflow {workflow_id} ran but did not pass complete verification.",
            })

    memory_candidates = []
    if status == "completed" and request.remember_outputs:
        try:
            memory_service = get_memory_service()
            for field in ("research_output", "analysis_output"):
                memory_candidates.append(memory_service.propose(
                    user.username, workflow_id, field, result[field],
                ))
        except PersistentMemoryError as exc:
            logger.warning("Memory proposal failed for workflow %s: %s", workflow_id, exc)
            raise HTTPException(
                status_code=exc.status,
                detail=f"Workflow {workflow_id} completed, but memory was not fully saved: {exc}",
            ) from None
        except (psycopg.Error, ObserverError):
            logger.error("Memory storage or witness unavailable for workflow %s", workflow_id)
            raise HTTPException(
                status_code=503,
                detail=f"Workflow {workflow_id} completed, but memory storage or its witness is unavailable.",
            ) from None

    return AgentResponse(
        workflow_id=workflow_id,
        execution_status=result["execution_status"],
        response=result["response"],
        delegations=result["delegations"],
        sub_delegations=result.get("sub_delegations", []),
        tool_results=result.get("tool_results", []),
        audit_receipts=audit_log.get_workflow(workflow_id),
        batches=batch_store.get_batches(workflow_id),
        anchor_status=anchor_result["status"],
        anchor_tx_hashes=anchor_result["tx_hashes"],
        memory_candidates=memory_candidates,
    )