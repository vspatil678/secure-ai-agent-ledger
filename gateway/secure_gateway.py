from authorization.delegation_signing import verify_delegation
from gateway.models import ToolRequest, ToolResult
from gateway.tools import ToolRegistry, default_registry

DEFAULT_TRUSTED_ISSUERS = {"root-agent"}


class ToolGateway:
    def __init__(
        self,
        registry: ToolRegistry | None = None,
        trusted_issuers: set[str] | None = None,
    ):
        self._registry = registry if registry is not None else default_registry()
        self._trusted_issuers = set(trusted_issuers or DEFAULT_TRUSTED_ISSUERS)

    @staticmethod
    def _deny(code: str) -> ToolResult:
        return ToolResult(status="denied", reason_code=code)

    def execute(self, request: ToolRequest) -> ToolResult:
        delegation = request.delegation

        if not verify_delegation(delegation):
            return self._deny("INVALID_SIGNATURE")
        if delegation.get("signer_id") not in self._trusted_issuers:
            return self._deny("UNTRUSTED_ISSUER")
        if delegation.get("agent_id") != request.agent_id:
            return self._deny("AGENT_MISMATCH")
        if delegation.get("workflow_id") != request.workflow_id:
            return self._deny("WORKFLOW_MISMATCH")
        if request.action not in delegation.get("allowed_actions", []):
            return self._deny("ACTION_NOT_ALLOWED")

        tool = self._registry.get(request.action)
        if tool is None:
            return self._deny("UNKNOWN_TOOL")

        try:
            output = tool(request.arguments)
        except ValueError:
            return ToolResult(status="error", reason_code="INVALID_ARGUMENTS")
        except Exception:
            return ToolResult(status="error", reason_code="TOOL_ERROR")

        return ToolResult(status="executed", output=output)