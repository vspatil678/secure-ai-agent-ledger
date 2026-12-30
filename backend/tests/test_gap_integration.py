import base64
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from fastapi import HTTPException

import agents.analysis_agent.agent as analysis_mod
import agents.research_agent.agent as research_mod
import agents.root_agent.agent as root_mod
from audit.receipts import audit_log
from auth.tokens import issue_token
from auth.users import User, user_store
from authorization.identity import key_registry
from backend.app.api.routes import agents as agents_route, audit as audit_route
from backend.app.core.config import settings
from blockchain.anchor_client import InMemoryAnchorClient
from gateway.tools import default_registry
from observation.client import CheckpointClient, ObserverClient, ObserverEvidenceClient
from observation.service import create_app as create_observer
from verification.client import VerifierClient, VerifierError
from verification.service import create_app as create_verifier

pytestmark = [pytest.mark.real_observer, pytest.mark.real_verifier]


def forward(server):
    def handle(request):
        response = server.request(
            request.method, request.url.path, headers=request.headers, content=request.content,
        )
        return httpx.Response(response.status_code, content=response.content, headers=response.headers)
    return httpx.MockTransport(handle)


@pytest.fixture
def integrated_gaps(monkeypatch, tmp_path, authenticated_client):
    key = Ed25519PrivateKey.generate()
    public = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
    execute, read, checkpoint, verify = [value * 40 for value in ("e", "r", "c", "v")]
    calls = []

    def model(arguments):
        prompt = arguments["prompt"]
        calls.append(prompt)
        if "You are the Research Agent" in prompt:
            return {"content": "Research evidence needs source review."}
        if "You are the Analysis Agent" in prompt:
            return {"content": "Analysis identifies limitations in the evidence."}
        return {"content": "{}"}

    registry = default_registry()
    registry.register("llm.generate", model)
    observer = TestClient(create_observer(
        str(tmp_path / "observer.sqlite"), key, execute, read, registry,
        checkpoint_token=checkpoint, gateway_public_key=key_registry.public_key_b64("gateway"),
    ))
    transport = forward(observer)
    executor = ObserverClient("http://127.0.0.1:8123", execute, public, transport)
    reader = ObserverEvidenceClient("http://127.0.0.1:8123", read, public, transport)
    writer = CheckpointClient("http://127.0.0.1:8123", checkpoint, public, transport)
    monkeypatch.setattr(audit_log, "_witness", writer)
    monkeypatch.setattr(audit_log, "_require_checkpoints", True)
    monkeypatch.setattr("gateway.secure_gateway.ObserverClient", lambda *args: executor)
    chain = InMemoryAnchorClient()
    verifier = TestClient(create_verifier(
        key_registry.public_key_b64("gateway"), verify, reader, chain,
        agent_public_keys={
            agent: key_registry.public_key_b64(agent) for agent in ("root-agent", "research-agent")
        },
        require_checkpoints=True,
    ))
    independent = VerifierClient("http://127.0.0.1:8124", verify, forward(verifier))
    for route in (agents_route, audit_route):
        monkeypatch.setattr(route, "VerifierClient", lambda *args: independent)
        monkeypatch.setattr(route, "get_anchor_client", lambda: chain)
    for module in (root_mod, research_mod, analysis_mod):
        monkeypatch.setattr(module, "create_llm", lambda config: SimpleNamespace())
    monkeypatch.setattr(settings, "MEMORY_ENABLED", True)
    monkeypatch.setattr(settings, "REQUIRE_COMPLETE_EVIDENCE", True)
    users = {name: User(name, role, "") for name, role in (
        ("test-operator", "operator"), ("test-admin", "admin"),
    )}
    monkeypatch.setattr(user_store, "get", users.get)
    return authenticated_client, None, calls, verifier


def test_missing_required_verifier_configuration_blocks_before_execution(integrated_gaps, monkeypatch):
    client, _, calls, _ = integrated_gaps

    def unavailable():
        raise VerifierError("not configured")

    monkeypatch.setattr(
        agents_route.VerifierClient("unused", "unused"), "require_complete_capabilities",
        unavailable,
    )
    calls.clear()
    response = client.post("/agents/execute", json={"prompt": "Should not execute"})
    assert response.status_code == 503
    assert calls == []


def test_verification_outage_after_execution_preserves_workflow_context(integrated_gaps, monkeypatch):
    client, _, calls, _ = integrated_gaps

    def unavailable(*args):
        raise HTTPException(status_code=503, detail="Independent verification unavailable")

    monkeypatch.setattr(audit_route, "_report", unavailable)
    response = client.post("/agents/execute", json={"prompt": "Record the completed execution"})
    assert calls
    assert response.status_code == 503
    detail = response.json()["detail"]
    assert detail["code"] == "VERIFICATION_UNAVAILABLE"
    assert "before retrying" in detail["message"]
    assert audit_log.get_workflow(detail["workflow_id"])[-1]["event_type"] == "workflow_finished"


