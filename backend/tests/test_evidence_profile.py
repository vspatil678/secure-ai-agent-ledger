import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from audit.receipts import AuditLog
from authorization.identity import key_registry
from backend.app.api.routes import audit as audit_route
from backend.app.core.config import settings
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway
from verification.client import VerifierClient, VerifierError
from verification.service import create_app

pytestmark = pytest.mark.real_verifier


def test_complete_evidence_refuses_legacy_or_unwitnessed_appends():
    class Witness:
        def record(self, receipt):
            pass

    log = AuditLog(require_checkpoints=True)
    with pytest.raises(RuntimeError, match="checkpointed"):
        log.append("new-workflow", "workflow_started", {})
    assert log.get_workflow("new-workflow") == []
    legacy = AuditLog()
    legacy.append("legacy", "workflow_started", {})
    strict = AuditLog(store=legacy._store, witness=Witness(), require_checkpoints=True)
    with pytest.raises(RuntimeError, match="checkpointed"):
        strict.append("legacy", "intent", {})
    assert len(legacy.get_workflow("legacy")) == 1


def test_hardened_gateway_does_not_execute_unwitnessed_intent(monkeypatch):
    monkeypatch.setattr(settings, "REQUIRE_COMPLETE_EVIDENCE", True)
    request = ToolRequest(
        workflow_id="unwitnessed", agent_id="research-agent", delegation={},
        action="text.word_count", arguments={"text": "test"},
    )
    result = ToolGateway(audit_log=AuditLog()).execute(request)
    assert (result.status, result.reason_code) == ("error", "CHECKPOINT_REQUIRED")


@pytest.mark.parametrize("change", [
    {"anchor_status": "not_checked"},
    {"independent_authority": "partial"},
    {"checkpoint_status": "partial"},
    {"checkpoint_count": 0},
    {"unsealed_receipts": 1},
    {"anchored_batches": 0},
    {"unanchored_batches": [1]},
])
def test_hardened_verification_rejects_incomplete_coverage(monkeypatch, change):
    result = {
        "anchor_status": "checked", "independent_authority": "checked",
        "checkpoint_status": "checked", "checkpoint_count": 1,
        "unsealed_receipts": 0, "anchored_batches": 1, "unanchored_batches": [],
    } | change

    class Verifier:
        def verify(self, *args):
            return result

    monkeypatch.setattr(settings, "REQUIRE_COMPLETE_EVIDENCE", True)
    monkeypatch.setattr(audit_route, "VerifierClient", lambda *args: Verifier())
    with pytest.raises(HTTPException) as error:
        audit_route._independent_check("workflow", [{"checkpoint_version": 1}], [{}])
    assert error.value.status_code == 503


def test_hardened_verification_accepts_complete_coverage(monkeypatch):
    result = {
        "anchor_status": "checked", "independent_authority": "checked",
        "checkpoint_status": "checked", "checkpoint_count": 1,
        "unsealed_receipts": 0, "anchored_batches": 1, "unanchored_batches": [],
    }

    class Verifier:
        def verify(self, *args):
            return result

    monkeypatch.setattr(settings, "REQUIRE_COMPLETE_EVIDENCE", True)
    monkeypatch.setattr(audit_route, "VerifierClient", lambda *args: Verifier())
    assert audit_route._independent_check("workflow", [{"checkpoint_version": 1}], [{}]) == result


def test_verifier_capabilities_require_authentication_and_report_disabled_checks():
    token = "test-capabilities-" + "x" * 32
    server = TestClient(create_app(key_registry.public_key_b64("gateway"), token))
    assert server.get("/capabilities").status_code == 401
    response = server.get("/capabilities", headers={"Authorization": f"Bearer {token}"})
    assert response.json() == {
        "observation": False, "checkpoints": False, "authority": False, "anchors": False,
    }


@pytest.mark.parametrize("capabilities", [
    {}, {"observation": True, "checkpoints": True, "authority": True, "anchors": False},
    {"observation": 1, "checkpoints": True, "authority": True, "anchors": True},
])
def test_readiness_does_not_accept_missing_or_truthy_capabilities(capabilities):
    client = VerifierClient(
        "http://127.0.0.1:8081", "test-token-" + "x" * 32,
        httpx.MockTransport(lambda request: httpx.Response(200, json=capabilities)),
    )
    with pytest.raises(VerifierError):
        client.require_complete_capabilities()
