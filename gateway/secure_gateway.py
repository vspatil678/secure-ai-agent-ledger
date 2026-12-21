import threading
from datetime import datetime, timezone
from typing import Callable

from audit.receipts import AuditLog, audit_log as default_audit_log
from authorization.crypto import canonical_bytes, sha256_hex
from authorization.delegation_signing import verify_delegation
from authorization.revocation import RevocationList, revocation_list as default_revocations
from gateway.models import ToolRequest, ToolResult
from gateway.tools import ToolRegistry, default_registry

DEFAULT_TRUSTED_ISSUERS = {"root-agent"}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ToolGateway:
    def __init__(
        self,
        registry: ToolRegistry | None = None,
        trusted_issuers: set[str] | None = None,
        audit_log: AuditLog | None = None,
        revocations: RevocationList | None = None,
        now_fn: Callable[[], datetime] = _utc_now,
    ):
        self._registry = registry if registry is not None else default_registry()
        self._trusted_issuers = set(trusted_issuers or DEFAULT_TRUSTED_ISSUERS)
        self._audit = audit_log if audit_log is not None else default_audit_log
        self._revocations = (
            revocations if revocations is not None else default_revocations
        )
        self._now = now_fn
        self._seen_lock = threading.Lock()
        self._seen_requests: set[tuple[str, str]] = set()

    @staticmethod
    def _deny(code: str) -> ToolResult:
        return ToolResult(status="denied", reason_code=code)

    def _mark_seen(self, key: tuple[str, str]) -> bool:
        """Atomically record a request. Returns False if it was already used."""
        with self._seen_lock:
            if key in self._seen_requests:
                return False
            self._seen_requests.add(key)
            return True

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
        result = self._authorize_and_run(request, delegation_id)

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
            return ToolResult(status="error", reason_code="AUDIT_OUTCOME_FAILED")

        return result

    def _expiry_check(self, delegation: dict) -> str | None:
        """Return a denial code, or None if the delegation is still valid."""
        raw = delegation.get("expires_at_utc")
        if not isinstance(raw, str) or not raw:
            return "INVALID_EXPIRY"
        try:
            expires_at = datetime.fromisoformat(raw)
        except ValueError:
            return "INVALID_EXPIRY"
        if expires_at.tzinfo is None:
            return "INVALID_EXPIRY"
        if self._now() >= expires_at:
            return "DELEGATION_EXPIRED"
        return None

    def _authorize_and_run(self, request: ToolRequest, delegation_id: str) -> ToolResult:
        delegation = request.delegation

        if not verify_delegation(delegation):
            return self._deny("INVALID_SIGNATURE")
        if delegation.get("signer_id") not in self._trusted_issuers:
            return self._deny("UNTRUSTED_ISSUER")
        if delegation.get("agent_id") != request.agent_id:
            return self._deny("AGENT_MISMATCH")
        if delegation.get("workflow_id") != request.workflow_id:
            return self._deny("WORKFLOW_MISMATCH")

        expiry_problem = self._expiry_check(delegation)
        if expiry_problem:
            return self._deny(expiry_problem)
        if self._revocations.is_revoked(delegation_id):
            return self._deny("DELEGATION_REVOKED")

        if request.action not in delegation.get("allowed_actions", []):
            return self._deny("ACTION_NOT_ALLOWED")

        # Replay check comes after authorization, so unauthenticated callers
        # cannot fill the seen-set with junk IDs.
        if not self._mark_seen((delegation_id, request.request_id)):
            return self._deny("REPLAYED_REQUEST")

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