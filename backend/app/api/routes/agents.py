from uuid import uuid4
from audit.batches import batch_store
from fastapi import APIRouter
from audit.receipts import audit_log
from agents.orchestration.graph import create_agent_graph
from backend.app.models.agent import AgentRequest, AgentResponse
from blockchain.anchor_client import get_anchor_client
from blockchain.anchoring import anchor_workflow_safely
from fastapi import APIRouter, Depends
from auth.deps import require_operator

router = APIRouter(prefix="/agents", tags=["Agents"], dependencies=[Depends(require_operator)])

workflow = create_agent_graph()

@router.post("/execute", response_model=AgentResponse)
def execute_agent(request: AgentRequest):
    initial_state = {
        "workflow_id": str(uuid4()),
        "user_input": request.prompt,
        "research_output": "",
        "analysis_output": "",
        "response": "",
        "execution_status": "pending",
        "delegations": [],
        "sub_delegations": []
    }

    result = workflow.invoke(initial_state)
    workflow_id = result["workflow_id"]
    batch_store.seal(workflow_id)
    anchor_result = anchor_workflow_safely(
        get_anchor_client(), workflow_id, batch_store.get_batches(workflow_id)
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


