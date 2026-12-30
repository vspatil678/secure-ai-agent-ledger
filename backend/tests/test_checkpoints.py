import base64

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from audit.receipts import AuditLog
from agents.models.delegation import DelegationRecord
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from backend.app.api.routes import audit as audit_route
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway
from observation.client import CheckpointClient, ObserverError, ObserverEvidenceClient
from observation.service import create_app
from observation import replay_checkpoints
from storage.memory import InMemoryChainStore
from verification.service import create_app as create_verifier
from verification.client import VerifierClient

pytestmark = pytest.mark.real_verifier

EXECUTE = "test-execute-" + "x" * 32
READ = "test-read-" + "y" * 32
CHECKPOINT = "test-checkpoint-" + "z" * 32
VERIFIER = "test-verifier-" + "v" * 32
WF = "wf-checkpoint"


@pytest.fixture
def setup(tmp_path):
    key = Ed25519PrivateKey.generate()
    public = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
    server = TestClient(create_app(
        str(tmp_path / "observer.sqlite"), key, EXECUTE, READ,
        checkpoint_token=CHECKPOINT, gateway_public_key=key_registry.public_key_b64("gateway"),
    ))

    def forward(request):
        response = server.request(request.method, request.url.path, headers=request.headers, content=request.content)
        return httpx.Response(response.status_code, content=response.content, headers=response.headers)

    transport = httpx.MockTransport(forward)
    writer = CheckpointClient("http://127.0.0.1:8123", CHECKPOINT, public, transport)
    reader = ObserverEvidenceClient("http://127.0.0.1:8123", READ, public, transport)
    verifier = TestClient(create_verifier(
        key_registry.public_key_b64("gateway"), VERIFIER, reader, require_checkpoints=True,
    ))
    return AuditLog(witness=writer), server, verifier, writer


def report(verifier, receipts):
    response = verifier.post("/verify", headers={"Authorization": f"Bearer {VERIFIER}"}, json={
        "workflow_id": WF, "receipts": receipts, "batches": [],
    })
    assert response.status_code == 200
    return response.json()


def test_witness_detects_missing_unsealed_non_tool_tail(setup):
    log, _, verifier, _ = setup
    first = log.append(WF, "delegation_selection", {})
    log.append(WF, "outcome", {})
    complete = report(verifier, log.get_workflow(WF))
    assert complete["checkpoint_status"] == "checked"
    assert complete["checkpoint_count"] == 2
    truncated = report(verifier, [first])
    assert "CHECKPOINTED_RECEIPT_MISSING" in {item["code"] for item in truncated["findings"]}


def test_missing_checkpoint_is_reported_and_failed_write_is_not_success(setup, monkeypatch):
    log, server, verifier, writer = setup

    class Offline:
        def record(self, receipt):
            raise ObserverError("offline")

    log._witness = Offline()
    with pytest.raises(ObserverError):
        log.append(WF, "delegation_selection", {})
    result = report(verifier, log.get_workflow(WF))
    assert "RECEIPT_CHECKPOINT_MISSING" in {item["code"] for item in result["findings"]}
    assert server.get(f"/workflows/{WF}/checkpoints").status_code == 401
    log._witness = writer
    with pytest.raises(ObserverError):
        log.append(WF, "delegation_selection", {})
    assert len(log.get_workflow(WF)) == 2
    monkeypatch.setattr(replay_checkpoints, "audit_log", log)
    monkeypatch.setattr(replay_checkpoints, "CheckpointClient", lambda *_args: writer)
    assert replay_checkpoints.replay(WF, apply=False) == 2
    assert replay_checkpoints.replay(WF, apply=True) == 2
    assert not report(verifier, log.get_workflow(WF))["findings"]


def test_replay_skips_only_a_leading_uncheckpointed_prefix(setup, monkeypatch):
    log, _, _, writer = setup
    recorded = []

    class Recorder:
        def record(self, receipt):
            recorded.append(receipt["sequence_no"])

    mixed = AuditLog()
    mixed.append(WF, "delegation_selection", {})
    legacy = mixed.get_workflow(WF)
    log.append(WF, "outcome", {})
    checkpointed = log.get_workflow(WF)
    monkeypatch.setattr(replay_checkpoints, "audit_log", log)
    monkeypatch.setattr(replay_checkpoints, "CheckpointClient", lambda *_args: Recorder())
    monkeypatch.setattr(replay_checkpoints, "verify_chain", lambda _receipts: [])

    monkeypatch.setattr(log, "get_workflow", lambda _wf: legacy + checkpointed)
    assert replay_checkpoints.replay(WF, apply=True) == 1
    assert recorded == [checkpointed[0]["sequence_no"]]

    monkeypatch.setattr(log, "get_workflow", lambda _wf: checkpointed + legacy)
    with pytest.raises(ValueError, match="not configured"):
        replay_checkpoints.replay(WF, apply=True)


def test_checkpoint_retries_are_idempotent_and_conflicts_rejected(setup):
    log, server, _, writer = setup
    receipt = log.append(WF, "delegation_selection", {})
    writer.record(receipt)
    assert server.post("/checkpoints", json=receipt, headers={"Authorization": f"Bearer {READ}"}).status_code == 401
    receipt["event_hash"] = "0" * 64
    assert server.post("/checkpoints", json=receipt, headers={"Authorization": f"Bearer {CHECKPOINT}"}).status_code == 422
    alternative = AuditLog(witness=type("Marker", (), {"record": lambda self, item: None})()).append(
        WF, "different_event", {}
    )
    with pytest.raises(ObserverError):
        writer.record(alternative)


def test_witnessed_head_confirmation_rejects_a_valid_but_stale_prefix(setup):
    log, server, _, writer = setup
    first = log.append(WF, "persistent_memory_proposed", {})
    writer.confirm_head(first)
    second = log.append(WF, "persistent_memory_revoked", {})
    with pytest.raises(ObserverError):
        writer.confirm_head(first)
    writer.confirm_head(second)
    assert server.post(
        "/checkpoints/head",
        json={key: second[key] for key in ("workflow_id", "sequence_no", "event_hash")},
        headers={"Authorization": f"Bearer {READ}"},
    ).status_code == 401


def test_legacy_receipts_are_explicitly_partial(setup):
    _, _, verifier, _ = setup
    receipt = AuditLog().append(WF, "delegation_selection", {})
    assert report(verifier, [receipt])["checkpoint_status"] == "partial"


def test_existing_workflows_remain_writable_and_partial_when_enabled(setup):
    _, _, verifier, writer = setup
    store = InMemoryChainStore()
    AuditLog(store=store).append(WF, "delegation_selection", {})
    log = AuditLog(store=store, witness=writer)
    receipt = log.append(WF, "delegation_selection", {})
    assert "checkpoint_version" not in receipt
    result = report(verifier, log.get_workflow(WF))
    assert result["checkpoint_status"] == "partial"
    assert result["checkpoint_count"] == 0


def test_previously_checkpointed_workflow_rejects_missing_witness(setup):
    _, _, _, writer = setup
    store = InMemoryChainStore()
    AuditLog(store=store, witness=writer).append(WF, "delegation_selection", {})
    with pytest.raises(RuntimeError, match="requires its witness"):
        AuditLog(store=store).append(WF, "delegation_selection", {})
    assert len(store.list_workflow(WF)) == 1


def test_dashboard_reports_omitted_checkpointed_workflow(setup, authenticated_client, monkeypatch):
    log, _, verifier, _ = setup
    log.append(WF, "delegation_selection", {})

    def forward(request):
        response = verifier.request(request.method, request.url.path, headers=request.headers, content=request.content)
        return httpx.Response(response.status_code, content=response.content, headers=response.headers)

    client = VerifierClient("http://127.0.0.1:8124", VERIFIER, httpx.MockTransport(forward))
    monkeypatch.setattr(audit_route, "VerifierClient", lambda *_args: client)
    monkeypatch.setattr(audit_route.audit_log, "get_workflow", lambda _workflow_id: [])
    monkeypatch.setattr(audit_route.batch_store, "get_batches", lambda _workflow_id: [])
    response = authenticated_client.get(f"/audit/{WF}/verify")
    assert response.status_code == 200
    assert "CHECKPOINTED_RECEIPT_MISSING" in {finding["code"] for finding in response.json()["findings"]}


def test_missing_decision_checkpoint_prevents_execution(setup, monkeypatch):
    log, _, _, writer = setup
    key_registry.register("root-agent")
    delegation = sign_delegation(DelegationRecord(
        workflow_id=WF, parent_agent_id="root-agent", agent_id="research-agent",
        task="test", allowed_actions=["text.word_count"],
    ).model_dump(), "root-agent")
    record_issuance(delegation, log)

    class FailDecision:
        def record(self, receipt):
            if receipt["event_type"] == "authorization_granted":
                raise ObserverError("checkpoint unavailable")
            writer.record(receipt)

    log._witness = FailDecision()
    gateway = ToolGateway(audit_log=log)
    calls = []
    monkeypatch.setattr(gateway, "_execute_observed", lambda *args: calls.append(args))
    result = gateway.execute(ToolRequest(
        workflow_id=WF, agent_id="research-agent", delegation=delegation,
        action="text.word_count", arguments={"text": "test"},
    ))
    assert result.status == "error"
    assert calls == []
