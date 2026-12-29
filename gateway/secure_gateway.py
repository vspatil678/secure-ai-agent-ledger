from storage.factory import seen_requests_backend
from datetime import datetime, timezone
import logging
from typing import Callable
from authorization.crypto import canonical_bytes, record_hash, sha256_hex
from audit.receipts import AuditLog, audit_log as default_audit_log
from authorization.chain import AuthorizationUnavailableError, validate_chain
from authorization.issuance import validate_recorded_issuance
from authorization.revocation import RevocationList, revocation_list as default_revocations
from gateway.models import ToolRequest, ToolResult
from gateway.tools import ToolRegistry, default_registry
from backend.app.core.config import settings
from observation.client import ObserverClient, ObserverError, ObserverOutcomeUnknown

DEFAULT_TRUSTED_ISSUERS = {"root-agent"}
logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ToolGateway:
    def __init__(
        self,
        registry: ToolRegistry | None = None,
        trusted_issuers: set[str] | None = None,
        audit_log: AuditLog | None = None,
        revocations: RevocationList | None = None,
        seen_store=None,
        now_fn: Callable[[], datetime] = _utc_now,
    ):
        self._registry = registry if registry is not None else default_registry()
        self._trusted_issuers = set(trusted_issuers or DEFAULT_TRUSTED_ISSUERS)
        self._audit = audit_log if audit_log is not None else default_audit_log
        self._revocations = (
            revocations if revocations is not None else default_revocations
        )
        self._now = now_fn
        self._seen = seen_store if seen_store is not None else seen_requests_backend()

    @staticmethod
    def _deny(code: str) -> ToolResult:
        return ToolResult(status="denied", reason_code=code)

    def _mark_seen(self, key: tuple[str, str]) -> bool:
        """Atomically record a request. Returns False if it was already used."""
        return self._seen.mark_seen(key)

    def execute(self, request: ToolRequest) -> ToolResult:
        delegation_id = str(request.delegation.get("delegation_id", ""))
        chain_ids = [
            str(link.get("delegation_id", ""))
            for link in [*request.delegation_chain, request.delegation]
        ]

        # 1. Intent receipt BEFORE anything else. If it cannot be written, do nothing.
        try:
            intent = self._audit.append(
                request.workflow_id,
                "intent",
                {
                    "agent_id": request.agent_id,
                    "request_id": request.request_id,
                    "delegation_id": delegation_id,
                    "delegation_chain_ids": chain_ids,
                    "delegation_chain_hashes": [
                        record_hash(link)
                        for link in [*request.delegation_chain, request.delegation]
                    ],
                    "action": request.action,
                    "request_hash": sha256_hex(canonical_bytes(request.arguments)),
                },
            )
        except Exception:
            return ToolResult(status="error", reason_code="AUDIT_UNAVAILABLE")

        # 2. Authorize and run
        result = self._authorize_and_run(request, delegation_id, intent)

        # 3. Outcome receipt
        try:
            outcome_fields = {
                "agent_id": request.agent_id,
                "delegation_id": delegation_id,
                "action": request.action,
                "intent_event_id": intent["event_id"],
                "status": result.status,
                "reason_code": result.reason_code,
                "result_hash": sha256_hex(canonical_bytes(result.output)),
            }
            if result.observation is not None:
                outcome_fields["observation"] = result.observation
            self._audit.append(
                request.workflow_id,
                "outcome",
                outcome_fields,
            )
        except Exception:
            return ToolResult(status="error", reason_code="AUDIT_OUTCOME_FAILED")

        return result

    def _authorize_and_run(
        self, request: ToolRequest, delegation_id: str, intent: dict
    ) -> ToolResult:
        if settings.REQUIRE_COMPLETE_EVIDENCE and intent.get("checkpoint_version") != 1:
            logger.error("Unwitnessed intent rejected in complete-evidence mode")
            return ToolResult(status="error", reason_code="CHECKPOINT_REQUIRED")
        chain = [*request.delegation_chain, request.delegation]

        try:
            denial = validate_chain(
                chain,
                request_agent_id=request.agent_id,
                request_workflow_id=request.workflow_id,
                trusted_issuers=self._trusted_issuers,
                revocations=self._revocations,
                now=self._now(),
            )
        except AuthorizationUnavailableError:
            logger.exception("Revocation check unavailable")
            return ToolResult(status="error", reason_code="AUTHORIZATION_UNAVAILABLE")
        if denial:
            return self._deny(denial)

        # Effective permissions are the leaf's, which are a subset of every ancestor's.
        if request.action not in request.delegation.get("allowed_actions", []):
            return self._deny("ACTION_NOT_ALLOWED")

        try:
            denial = validate_recorded_issuance(
                chain, self._audit.get_workflow(request.workflow_id), intent["sequence_no"]
            )
        except Exception:
            logger.exception("Delegation issuance check unavailable")
            return ToolResult(status="error", reason_code="AUTHORIZATION_UNAVAILABLE")
        if denial:
            return self._deny(denial)

        # Replay check comes after authorization, so unauthenticated callers
        # cannot fill the seen-set with junk IDs.
        try:
            is_new = self._mark_seen((delegation_id, request.request_id))
        except Exception:
            logger.exception("Replay protection unavailable")
            return ToolResult(status="error", reason_code="AUTHORIZATION_UNAVAILABLE")
        if not is_new:
            return self._deny("REPLAYED_REQUEST")

        tool = self._registry.get(request.action)
        if tool is None:
            return self._deny("UNKNOWN_TOOL")

        try:
            self._audit.append(request.workflow_id, "authorization_granted", {
                "intent_event_id": intent["event_id"],
                "agent_id": request.agent_id,
                "action": request.action,
            })
        except Exception:
            logger.exception("Could not record authorization decision")
            return ToolResult(status="error", reason_code="AUDIT_UNAVAILABLE")

        return self._execute_observed(request, intent["event_id"])

    def _execute_observed(self, request: ToolRequest, intent_event_id: str) -> ToolResult:
        try:
            client = ObserverClient(
                settings.OBSERVER_URL, settings.OBSERVER_EXECUTE_TOKEN,
                settings.OBSERVER_PUBLIC_KEY,
            )
            return client.execute(request, intent_event_id)
        except ObserverOutcomeUnknown:
            logger.exception("Independent tool outcome could not be confirmed")
            return ToolResult(status="error", reason_code="OBSERVER_OUTCOME_UNKNOWN")
        except ObserverError:
            logger.exception("Independent tool observer unavailable or untrusted")
            return ToolResult(status="error", reason_code="OBSERVER_UNAVAILABLE")