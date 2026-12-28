from uuid import uuid4

from agents.models.delegation import DelegationRecord
from audit.batches import batch_store
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway

key_registry.register("root-agent")


def make_workflow(requests=2):
    """7 receipts: 1 issuance, then intent, decision and outcome per request. Sealed."""
    wf = f"wf-dash-{uuid4()}"
    delegation = sign_delegation(
        DelegationRecord(
            workflow_id=wf,
            parent_agent_id="root-agent",
            agent_id="research-agent",
            task="t",
            allowed_actions=["text.word_count"],
        ).model_dump(),
        "root-agent",
    )
    record_issuance(delegation)
    gateway = ToolGateway()
    for _ in range(requests):
        gateway.execute(
            ToolRequest(
                workflow_id=wf,
                agent_id="research-agent",
                delegation=delegation,
                action="text.word_count",
                arguments={"text": "a b"},
            )
        )
    batch_store.seal(wf)
    return wf


def fetch_receipts(client, wf):
    return client.get(f"/audit/{wf}/receipts").json()["receipts"]


def post_bundle(client, wf, receipts):
    return client.post(f"/audit/{wf}/verify-bundle", json={"receipts": receipts})


def test_receipts_endpoint(authenticated_client):
    client = authenticated_client
    wf = make_workflow()
    assert [r["sequence_no"] for r in fetch_receipts(client, wf)] == list(range(1, 8))


def test_unknown_workflow(authenticated_client):
    client = authenticated_client
    assert client.get("/audit/wf-nope/receipts").json()["receipts"] == []
    assert client.get("/audit/wf-nope/verify").status_code == 404
    assert post_bundle(client, "wf-nope", []).status_code == 404


def test_verify_reports_layers(authenticated_client):
    client = authenticated_client
    wf = make_workflow()
    body = client.get(f"/audit/{wf}/verify").json()
    assert body["valid"] is True
    assert body["layers"] == {"L1": [], "L2": [], "L3": []}


def test_bundle_untouched_is_valid(authenticated_client):
    client = authenticated_client
    wf = make_workflow()
    body = post_bundle(client, wf, fetch_receipts(client, wf)).json()
    assert body["valid"] is True


def test_bundle_edit_detected_at_every_layer(authenticated_client):
    client = authenticated_client
    wf = make_workflow()
    receipts = fetch_receipts(client, wf)
    next(r for r in receipts if r["event_type"] == "outcome")["status"] = "denied"

    body = post_bundle(client, wf, receipts).json()
    assert body["valid"] is False
    assert "HASH_MISMATCH" in body["layers"]["L1"]
    assert "MERKLE_ROOT_MISMATCH" in body["layers"]["L2"]
    assert "MERKLE_ROOT_MISMATCH" in body["layers"]["L3"]


def test_bundle_tail_deletion_missed_by_l1_caught_by_batches(authenticated_client):
    client = authenticated_client
    wf = make_workflow()
    body = post_bundle(client, wf, fetch_receipts(client, wf)[:4]).json()  # newest request removed
    assert body["layers"]["L1"] == []
    assert "SEALED_RECEIPTS_MISSING" in body["layers"]["L2"]


def test_bundle_does_not_change_stored_data(authenticated_client):
    client = authenticated_client
    wf = make_workflow()
    before = fetch_receipts(client, wf)
    tampered = fetch_receipts(client, wf)
    tampered[1]["action"] = "tool.something_else"
    post_bundle(client, wf, tampered)
    assert fetch_receipts(client, wf) == before


def test_bundle_malformed_rejected(authenticated_client):
    client = authenticated_client
    wf = make_workflow()
    bad = [{"sequence_no": "x"}, {"sequence_no": 2}]
    assert post_bundle(client, wf, bad).status_code == 422


def test_bundle_too_large_rejected(authenticated_client):
    client = authenticated_client
    wf = make_workflow()
    assert post_bundle(client, wf, [{}] * 5001).status_code == 422