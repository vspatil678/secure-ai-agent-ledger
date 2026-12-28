import base64
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from agents.models.delegation import DelegationRecord
from audit.batches import batch_store
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from backend.app.api.routes import audit as audit_route
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway
from observation.client import ObserverClient, ObserverEvidenceClient
from observation.service import create_app as create_observer
from verification.client import VerifierClient, VerifierError
from verification.service import create_app as create_verifier

pytestmark = [pytest.mark.real_observer, pytest.mark.real_verifier]
WRITE = "test-observer-execute-" + "x" * 32
READ = "test-observer-read-" + "y" * 32
VERIFY = "test-verifier-token-" + "z" * 32


@pytest.fixture
def integrated(monkeypatch, tmp_path):
    key = Ed25519PrivateKey.generate()
    public = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
    observer = TestClient(create_observer(str(tmp_path / "observer.sqlite"), key, WRITE, READ))

    def forward_observer(request):
        response = observer.request(
            request.method, request.url.path, headers=request.headers, content=request.content
        )
        return httpx.Response(response.status_code, content=response.content, headers=response.headers)

    transport = httpx.MockTransport(forward_observer)
    executor = ObserverClient("http://127.0.0.1:8123", WRITE, public, transport)
    reader = ObserverEvidenceClient("http://127.0.0.1:8123", READ, public, transport)
    verifier = TestClient(create_verifier(
        key_registry.public_key_b64("gateway"), VERIFY, reader,
        agent_public_keys={agent: key_registry.public_key_b64(agent) for agent in ("root-agent", "research-agent")},
    ))

    def forward_verifier(request):
        response = verifier.request(
            request.method, request.url.path, headers=request.headers, content=request.content
        )
        return httpx.Response(response.status_code, content=response.content, headers=response.headers)

    independent = VerifierClient("http://127.0.0.1:8124", VERIFY, httpx.MockTransport(forward_verifier))
    monkeypatch.setattr("gateway.secure_gateway.ObserverClient", lambda *_args: executor)
    monkeypatch.setattr(audit_route, "VerifierClient", lambda *_args: independent)

    workflow_id = f"wf-independent-{uuid4()}"
    delegation = sign_delegation(DelegationRecord(
        workflow_id=workflow_id, parent_agent_id="root-agent", agent_id="research-agent",
        task="test", allowed_actions=["text.word_count"],
    ).model_dump(), "root-agent")
    record_issuance(delegation)
    result = ToolGateway().execute(ToolRequest(
        workflow_id=workflow_id, agent_id="research-agent", delegation=delegation,
        action="text.word_count", arguments={"text": "a b c"},
    ))
    assert result.status == "executed"
    batch_store.seal(workflow_id)
    return workflow_id


def test_dashboard_verification_uses_independent_observer(authenticated_client, integrated):
    response = authenticated_client.get(f"/audit/{integrated}/verify")
    assert response.status_code == 200
    result = response.json()
    assert result["valid"] is True
    assert result["independent_verification"] == "checked"
    assert result["independent_authority"] == "checked"
    assert result["independent_observed_operations"] == 1
    assert result["independent_anchor_status"] == "not_checked"


def test_verification_detects_entire_local_receipt_omission(
    authenticated_client, integrated, monkeypatch,
):
    monkeypatch.setattr(audit_route.audit_log, "get_workflow", lambda _workflow_id: [])
    monkeypatch.setattr(audit_route.batch_store, "get_batches", lambda _workflow_id: [])
    response = authenticated_client.get(f"/audit/{integrated}/verify")
    assert response.status_code == 200
    result = response.json()
    assert result["valid"] is False
    assert {"RECEIPTS_MISSING", "UNRECORDED_TOOL_EXECUTION"} <= {
        finding["code"] for finding in result["findings"]
    }


def test_verifier_unavailable_returns_service_error(authenticated_client, integrated, monkeypatch):
    class Offline:
        def verify(self, *_args):
            raise VerifierError("unavailable")

    monkeypatch.setattr(audit_route, "VerifierClient", lambda *_args: Offline())
    response = authenticated_client.get(f"/audit/{integrated}/verify")
    assert response.status_code == 503
    assert response.json()["detail"] == "Independent verification unavailable"


@pytest.mark.parametrize(
    ("mode", "expected"), [
        ("deleted", "OBSERVER_EVIDENCE_MISSING"),
        ("bad_signature", "OBSERVER_SIGNATURE_INVALID"),
    ],
)
def test_independent_observer_evidence_failures_reach_dashboard(
    authenticated_client, integrated, monkeypatch, mode, expected,
):
    original = ObserverEvidenceClient.get_workflow

    def altered(self, workflow_id):
        observations = original(self, workflow_id)
        if mode == "deleted":
            return []
        observations[0]["started"]["signature"] = "invalid"
        return observations

    monkeypatch.setattr(ObserverEvidenceClient, "get_workflow", altered)
    response = authenticated_client.get(f"/audit/{integrated}/verify")
    assert response.status_code == 200
    result = response.json()
    assert result["valid"] is False
    assert expected in {finding["code"] for finding in result["findings"]}
