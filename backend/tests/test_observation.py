import base64
import json

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from agents.models.delegation import DelegationRecord
from audit.receipts import AuditLog
from audit.receipts import audit_log
from backend.app.core.config import settings
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from gateway.model import MediatedModel
from gateway.models import ModelGatewayError, ToolRequest
from gateway.secure_gateway import ToolGateway
from gateway.tools import ToolRegistry
from observation.client import ObserverClient, ObserverEvidenceClient, ObserverOutcomeUnknown
from observation.generate_key import create_key
from observation.service import create_app
from verification.service import create_app as create_verifier

pytestmark = pytest.mark.real_observer
WRITE_TOKEN = "test-execute-token-" + "x" * 32
READ_TOKEN = "test-observer-read-" + "y" * 32


def test_observer_key_generation_is_encrypted_and_never_overwrites(tmp_path):
    path = tmp_path / "observer.key"
    password = "test-only-passphrase"
    public = create_key(path, password)
    original = path.read_bytes()
    key = load_pem_private_key(original, password.encode())
    assert base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode() == public
    with pytest.raises(FileExistsError):
        create_key(path, password)
    assert path.read_bytes() == original


@pytest.mark.parametrize(("action", "read_timeout"), [
    ("llm.generate", 300), ("text.word_count", 15),
])
def test_observer_allows_longer_for_model_generation(observer, action, read_timeout):
    client, _, _, _ = observer
    timeouts = []

    def timeout(request):
        timeouts.append(request.extensions["timeout"])
        raise httpx.ReadTimeout("test timeout", request=request)

    client._transport = httpx.MockTransport(timeout)
    request = gateway_request(AuditLog()).model_copy(update={"action": action})
    with pytest.raises(ObserverOutcomeUnknown):
        client.execute(request, "test-intent")
    assert timeouts[0]["connect"] == 15
    assert timeouts[0]["read"] == read_timeout


@pytest.fixture
def observer(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "observer.sqlite"
    app = create_app(str(path), key, WRITE_TOKEN, READ_TOKEN)
    test_client = TestClient(app)
    public = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

    def forward(request):
        response = test_client.request(
            request.method, request.url.path, headers=request.headers, content=request.content
        )
        return httpx.Response(response.status_code, content=response.content, headers=response.headers)

    client = ObserverClient("http://127.0.0.1:8123", WRITE_TOKEN, public, httpx.MockTransport(forward))
    return client, test_client, path, key


def gateway_request(log):
    key_registry.register("root-agent")
    delegation = sign_delegation(DelegationRecord(
        workflow_id="wf-observed", parent_agent_id="root-agent", agent_id="research-agent",
        task="test", allowed_actions=["text.word_count"],
    ).model_dump(), "root-agent")
    record_issuance(delegation, log)
    return ToolRequest(
        workflow_id="wf-observed", agent_id="research-agent", delegation=delegation,
        action="text.word_count", arguments={"text": "private-marker a b"},
    )


def test_gateway_executes_at_observer_and_records_signed_evidence(observer, monkeypatch):
    client, server, path, key = observer
    monkeypatch.setattr("gateway.secure_gateway.ObserverClient", lambda *args: client)
    log = AuditLog()
    request = gateway_request(log)

    result = ToolGateway(audit_log=log).execute(request)
    assert (result.status, result.output) == ("executed", {"word_count": 3})
    receipts = log.get_workflow(request.workflow_id)
    assert receipts[-1]["observation"] == result.observation
    response = server.get(
        f"/workflows/{request.workflow_id}/evidence",
        headers={"Authorization": f"Bearer {READ_TOKEN}"},
    )
    assert response.status_code == 200
    assert response.json()["observations"] == [result.observation]
    assert b"private-marker" not in path.read_bytes()
    assert "private-marker" not in json.dumps(receipts)

    restarted = TestClient(create_app(str(path), key, WRITE_TOKEN, READ_TOKEN))
    assert restarted.get(
        f"/workflows/{request.workflow_id}/evidence",
        headers={"Authorization": f"Bearer {READ_TOKEN}"},
    ).json()["observations"] == [result.observation]


def test_unavailable_observer_fails_closed(monkeypatch):
    log = AuditLog()
    calls = []
    registry = ToolRegistry()
    registry.register("text.word_count", lambda args: calls.append(args) or {})
    monkeypatch.setattr("gateway.secure_gateway.settings.OBSERVER_URL", "")
    result = ToolGateway(audit_log=log, registry=registry).execute(gateway_request(log))
    assert (result.status, result.reason_code) == ("error", "OBSERVER_UNAVAILABLE")
    assert calls == []
    assert log.get_workflow("wf-observed")[-1]["reason_code"] == "OBSERVER_UNAVAILABLE"


def test_observer_authentication_and_replay(observer):
    _, server, _, _ = observer
    data = {
        "workflow_id": "w", "request_id": "r", "intent_event_id": "i",
        "agent_id": "a", "action": "text.word_count", "arguments": {"text": "one two"},
    }
    assert server.post("/execute", json=data).status_code == 401
    headers = {"Authorization": f"Bearer {WRITE_TOKEN}"}
    assert server.post("/execute", json=data, headers=headers).status_code == 200
    assert server.post("/execute", json=data, headers=headers).status_code == 409
    assert server.get("/workflows/w/evidence", headers=headers).status_code == 401
    evidence = server.get(
        "/workflows/w/evidence", headers={"Authorization": f"Bearer {READ_TOKEN}"}
    ).json()["observations"]
    assert len(evidence) == 1
    assert evidence[0]["started"]["phase"] == "started"
    assert evidence[0]["finished"]["phase"] == "finished"


def test_tampered_observer_evidence_is_not_accepted(observer, monkeypatch):
    client, server, _, key = observer
    public = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

    def tamper(request):
        response = server.post("/execute", headers=request.headers, content=request.content)
        body = response.json()
        body["finished"]["result_hash"] = "0" * 64
        return httpx.Response(200, json=body)

    client = ObserverClient(
        "http://127.0.0.1:8123", WRITE_TOKEN, public, httpx.MockTransport(tamper)
    )
    monkeypatch.setattr("gateway.secure_gateway.ObserverClient", lambda *args: client)
    log = AuditLog()
    result = ToolGateway(audit_log=log).execute(gateway_request(log))
    assert (result.status, result.reason_code) == ("error", "OBSERVER_OUTCOME_UNKNOWN")
    assert len(server.get(
        "/workflows/wf-observed/evidence",
        headers={"Authorization": f"Bearer {READ_TOKEN}"},
    ).json()["observations"]) == 1


def test_independent_verifier_detects_deleted_gateway_evidence(observer, monkeypatch):
    client, server, _, key = observer
    monkeypatch.setattr("gateway.secure_gateway.ObserverClient", lambda *args: client)
    log = AuditLog()
    request = gateway_request(log)
    assert ToolGateway(audit_log=log).execute(request).status == "executed"
    public = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

    def forward(request):
        response = server.request(request.method, request.url.path, headers=request.headers)
        return httpx.Response(response.status_code, content=response.content, headers=response.headers)

    evidence_client = ObserverEvidenceClient(
        "http://127.0.0.1:8123", READ_TOKEN, public, httpx.MockTransport(forward)
    )
    token = "test-verifier-token-" + "z" * 32
    verifier = TestClient(
        create_verifier(key_registry.public_key_b64("gateway"), token, evidence_client),
        headers={"Authorization": f"Bearer {token}"},
    )
    receipts = log.get_workflow(request.workflow_id)
    bundle = {"workflow_id": request.workflow_id, "receipts": receipts, "batches": []}
    complete = verifier.post("/verify", json=bundle).json()
    assert complete["no_findings"] is True
    assert complete["independent_tool_observation"] == "checked"

    bundle["receipts"] = receipts[:1]
    missing = verifier.post("/verify", json=bundle).json()
    assert missing["no_findings"] is False
    assert "UNRECORDED_TOOL_EXECUTION" in {f["code"] for f in missing["findings"]}


def test_independent_verifier_fails_if_observer_unavailable(observer):
    _, _, _, key = observer
    public = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

    def offline(request):
        raise httpx.ConnectError("unavailable", request=request)

    evidence_client = ObserverEvidenceClient(
        "http://127.0.0.1:8123", READ_TOKEN, public, httpx.MockTransport(offline)
    )
    token = "test-verifier-token-" + "z" * 32
    verifier = TestClient(
        create_verifier(key_registry.public_key_b64("gateway"), token, evidence_client),
        headers={"Authorization": f"Bearer {token}"},
    )
    log = AuditLog()
    log.append("w", "workflow_started", {})
    response = verifier.post(
        "/verify", json={"workflow_id": "w", "receipts": log.get_workflow("w"), "batches": []}
    )
    assert response.status_code == 503


def test_model_call_is_executed_by_observer_with_hash_only_evidence(observer, monkeypatch):
    client, server, path, _ = observer
    monkeypatch.setattr("gateway.secure_gateway.ObserverClient", lambda *args: client)
    calls = []

    class RemoteModel:
        def invoke(self, prompt):
            calls.append(prompt)
            return type("Message", (), {"content": "private-model-response"})()

    class LocalModel:
        def invoke(self, prompt):
            raise AssertionError("The gateway must not invoke the local model")

    monkeypatch.setattr("llm.factory.create_llm", lambda selected: RemoteModel())
    workflow_id = "wf-observed-model"
    delegation = sign_delegation(DelegationRecord(
        workflow_id=workflow_id, parent_agent_id="root-agent", agent_id="research-agent",
        task="test", allowed_actions=["llm.generate"],
    ).model_dump(), "root-agent")
    record_issuance(delegation)
    model = MediatedModel(
        workflow_id=workflow_id, agent_id="research-agent", delegation=delegation,
        model=LocalModel(), settings=settings,
    )

    assert model.invoke("private-model-prompt").content == "private-model-response"
    assert calls == ["private-model-prompt"]
    receipts = audit_log.get_workflow(workflow_id)
    assert [r["event_type"] for r in receipts] == [
        "delegation_issued", "intent", "authorization_granted", "outcome",
    ]
    assert receipts[1]["action"] == "llm.generate"
    evidence = server.get(
        f"/workflows/{workflow_id}/evidence",
        headers={"Authorization": f"Bearer {READ_TOKEN}"},
    ).json()["observations"]
    serialized = json.dumps(receipts) + json.dumps(evidence)
    assert "private-model-prompt" not in serialized
    assert "private-model-response" not in serialized
    assert b"private-model-prompt" not in path.read_bytes()
    assert b"private-model-response" not in path.read_bytes()


def test_model_call_fails_closed_when_observer_is_missing(monkeypatch):
    calls = []

    class LocalModel:
        def invoke(self, prompt):
            calls.append(prompt)
            return type("Message", (), {"content": "unexpected"})()

    workflow_id = "wf-model-no-observer"
    delegation = sign_delegation(DelegationRecord(
        workflow_id=workflow_id, parent_agent_id="root-agent", agent_id="research-agent",
        task="test", allowed_actions=["llm.generate"],
    ).model_dump(), "root-agent")
    record_issuance(delegation)
    monkeypatch.setattr("gateway.secure_gateway.settings.OBSERVER_URL", "")
    model = MediatedModel(
        workflow_id=workflow_id, agent_id="research-agent", delegation=delegation,
        model=LocalModel(), settings=settings,
    )
    with pytest.raises(ModelGatewayError, match="OBSERVER_UNAVAILABLE"):
        model.invoke("test")
    assert calls == []
