from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from audit.lifecycle import LIFECYCLE_VERSION
from agents.orchestration.graph import create_agent_graph
from agents.orchestration.memory_guard import MemoryGuardError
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

router = APIRouter(prefix="/agents", tags=["Agents"], dependencies=[Depends(require_operator)])

workflow = create_agent_graph()


@router.post("/execute", response_model=AgentResponse)
def execute_agent(request: AgentRequest, user: User = Depends(require_operator)):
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
    except MemoryGuardError as exc:
        result, status, error_type = None, "failed", type(exc).__name__
        memory_blocked = True
    except Exception as exc:
        # Only the exception class name is recorded, never its message.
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
    )