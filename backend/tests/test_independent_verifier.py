import base64
import os
import json
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

from audit.batches import BatchStore
from audit.receipts import AuditLog
from blockchain.anchor_client import AnchorError, InMemoryAnchorClient
from authorization.identity import key_registry
from storage.memory import InMemoryChainStore
from verification.service import create_app

TOKEN = "test-only-verifier-token-" + "x" * 32


@pytest.fixture
def bundle():
    log = AuditLog()
    log.append("wf-independent", "workflow_started", {"lifecycle_version": 1})
    log.append("wf-independent", "workflow_finished", {"status": "completed"})
    batches = BatchStore(audit=log, store=InMemoryChainStore())
    batches.seal("wf-independent")
    return {
        "workflow_id": "wf-independent",
        "receipts": log.get_workflow("wf-independent"),
        "batches": batches.get_batches("wf-independent"),
    }


@pytest.fixture
def client():
    app = create_app(key_registry.public_key_b64("gateway"), TOKEN)
    return TestClient(app, headers={"Authorization": f"Bearer {TOKEN}"})


def test_verifies_signed_bundle_without_claiming_anchor_or_observation(client, bundle):
    response = client.post("/verify", json=bundle)
    assert response.status_code == 200
    result = response.json()
    assert result["no_findings"] is True
    assert result["anchor_status"] == "not_checked"
    assert result["independent_tool_observation"] == "not_checked"


def test_rejects_tampered_receipt(client, bundle):
    bundle["receipts"][1]["status"] = "changed"
    result = client.post("/verify", json=bundle).json()
    assert result["no_findings"] is False
    assert "SIGNATURE_INVALID" in {finding["code"] for finding in result["findings"]}


def test_wrong_public_key_rejects_signatures(bundle):
    raw = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    client = TestClient(
        create_app(base64.b64encode(raw).decode(), TOKEN),
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    result = client.post("/verify", json=bundle).json()
    assert result["no_findings"] is False
    assert "SIGNATURE_INVALID" in {finding["code"] for finding in result["findings"]}


def test_requires_authentication_and_valid_configuration(bundle):
    app = create_app(key_registry.public_key_b64("gateway"), TOKEN)
    assert TestClient(app).post("/verify", json=bundle).status_code == 401
    with pytest.raises(ValueError):
        create_app(key_registry.public_key_b64("gateway"), "short")
    with pytest.raises(ValueError):
        create_app("not-a-public-key", TOKEN)


def test_rejects_mixed_workflows_and_invalid_ranges(client, bundle):
    bundle["receipts"][0]["workflow_id"] = "different"
    assert client.post("/verify", json=bundle).status_code == 422
    bundle["receipts"][0]["workflow_id"] = bundle["workflow_id"]
    bundle["batches"][0]["last_seq"] = 10**12
    assert client.post("/verify", json=bundle).status_code == 422


def test_unsealed_receipts_are_visible(client, bundle):
    bundle["batches"] = []
    result = client.post("/verify", json=bundle).json()
    assert result["no_findings"] is True
    assert result["unsealed_receipts"] == 2
    assert result["anchor_status"] == "not_checked"


def test_verifier_runs_in_separate_process(bundle):
    env = {
        key: os.environ[key] for key in ("SYSTEMROOT", "PATH", "TEMP", "TMP")
        if key in os.environ
    }
    env["VERIFIER_GATEWAY_PUBLIC_KEY"] = key_registry.public_key_b64("gateway")
    env["VERIFIER_API_TOKEN"] = TOKEN
    script = """
import json, os, sys
from fastapi.testclient import TestClient
from verification.service import create_app
assert "authorization.identity" not in sys.modules
client = TestClient(create_app(), headers={"Authorization": "Bearer " + os.environ["VERIFIER_API_TOKEN"]})
assert client.get("/health").json()["status"] == "ok"
response = client.post("/verify", json=json.load(sys.stdin))
assert response.status_code == 200 and response.json()["no_findings"] is True
assert "authorization.identity" not in sys.modules
"""
    result = subprocess.run(
        [sys.executable, "-c", script], input=json.dumps(bundle),
        text=True, env=env, capture_output=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr


def test_export_public_key_from_encrypted_key(tmp_path, monkeypatch, capsys):
    from verification.export_public_key import main

    private = Ed25519PrivateKey.generate()
    path = tmp_path / "gateway.key"
    path.write_bytes(private.private_bytes(
        Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"test-passphrase"),
    ))
    monkeypatch.setenv("VERIFIER_EXPORT_KEY_PASSPHRASE", "test-passphrase")
    monkeypatch.setattr(sys, "argv", ["export_public_key", "--key", str(path)])

    main()
    exported = base64.b64decode(capsys.readouterr().out.strip(), validate=True)
    assert exported == private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def test_verifier_checks_independently_fetched_anchor(bundle):
    chain = InMemoryAnchorClient()
    chain.anchor_batch(bundle["batches"][0])
    client = TestClient(
        create_app(key_registry.public_key_b64("gateway"), TOKEN, anchor_client=chain),
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    result = client.post("/verify", json=bundle).json()
    assert result["no_findings"] is True
    assert (result["anchor_status"], result["anchored_batches"]) == ("checked", 1)

    bundle["receipts"] = bundle["receipts"][:1]
    changed = client.post("/verify", json=bundle).json()
    assert "ANCHORED_RECEIPTS_MISSING" in {f["code"] for f in changed["findings"]}


def test_verifier_reports_independent_chain_outage(bundle):
    class Offline:
        def anchor_count(self, workflow_id):
            raise AnchorError("unavailable")

    client = TestClient(
        create_app(key_registry.public_key_b64("gateway"), TOKEN, anchor_client=Offline()),
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert client.post("/verify", json=bundle).status_code == 503
