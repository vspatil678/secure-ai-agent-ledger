from audit.receipts import AuditLog, audit_log as default_audit_log
from authorization.crypto import canonical_bytes, sha256_hex
from authorization.delegation_signing import verify_delegation
from gateway.models import ToolRequest, ToolResult
from gateway.tools import ToolRegistry, default_registry

DEFAULT_TRUSTED_ISSUERS = {"root-agent"}


class ToolGateway:
    def __init__(
        self,
        registry: ToolRegistry | None = None,
        trusted_issuers: set[str] | None = None,
        audit_log: AuditLog | None = None,
    ):
        self._registry = registry if registry is not None else default_registry()
        self._trusted_issuers = set(trusted_issuers or DEFAULT_TRUSTED_ISSUERS)
        self._audit = audit_log if audit_log is not None else default_audit_log

    @staticmethod
    def _deny(code: str) -> ToolResult:
        return ToolResult(status="denied", reason_code=code)

    def execute(self, request: ToolRequest) -> ToolResult:
        delegation_id = str(request.delegation.get("delegation_id", ""))

        # 1. Intent receipt BEFORE anything else. If it cannot be written, do nothing.
        try:
            intent = self._audit.append(
                request.workflow_id,
                "intent",
                {
                    "agent_id": request.agent_id,
                    "delegation_id": delegation_id,
                    "action": request.action,
                    "request_hash": sha256_hex(canonical_bytes(request.arguments)),
                },
            )
        except Exception:
            return ToolResult(status="error", reason_code="AUDIT_UNAVAILABLE")

        # 2. Authorize and run
        result = self._authorize_and_run(request)

        # 3. Outcome receipt
        try:
            self._audit.append(
                request.workflow_id,
                "outcome",
                {
                    "agent_id": request.agent_id,
                    "delegation_id": delegation_id,
                    "action": request.action,
                    "intent_event_id": intent["event_id"],
                    "status": result.status,
                    "reason_code": result.reason_code,
                    "result_hash": sha256_hex(canonical_bytes(result.output)),
                },
            )
        except Exception:
            # The tool may already have run; the intent receipt without an outcome
            # is what a reconciliation check will later flag.
            return ToolResult(status="error", reason_code="AUDIT_OUTCOME_FAILED")

        return result

    def _authorize_and_run(self, request: ToolRequest) -> ToolResult:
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