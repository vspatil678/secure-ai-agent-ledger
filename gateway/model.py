from types import SimpleNamespace

from gateway.models import ModelGatewayError, ToolRequest
from gateway.secure_gateway import ToolGateway
from gateway.tools import ToolRegistry
from llm.factory import llm_identity


class MediatedModel:
    def __init__(self, *, workflow_id: str, agent_id: str, delegation: dict, model, settings):
        self._workflow_id = workflow_id
        self._agent_id = agent_id
        self._delegation = delegation
        self._identity = llm_identity(settings)
        registry = ToolRegistry()
        registry.register("llm.generate", lambda args: {"content": model.invoke(args["prompt"]).content})
        self._gateway = ToolGateway(registry=registry)

    def invoke(self, prompt: str):
        request = ToolRequest(
            workflow_id=self._workflow_id,
            agent_id=self._agent_id,
            delegation=self._delegation,
            action="llm.generate",
            arguments={
                "provider": self._identity["llm_provider"],
                "model": self._identity["llm_model"],
                "prompt": prompt,
            },
        )
        result = self._gateway.execute(request)
        if result.status != "executed" or "content" not in result.output:
            raise ModelGatewayError(f"Model call blocked: {result.reason_code}")
        return SimpleNamespace(content=result.output["content"])


def delegated_model(state: dict, agent_id: str, model, settings) -> MediatedModel:
    delegation = next(
        (d for d in state.get("delegations", []) if d.get("agent_id") == agent_id), None
    )
    if delegation is None:
        raise ModelGatewayError(f"No model delegation for {agent_id}")
    return MediatedModel(
        workflow_id=state["workflow_id"], agent_id=agent_id,
        delegation=delegation, model=model, settings=settings,
    )
