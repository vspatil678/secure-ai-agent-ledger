import hashlib
import json

import backend.app.api.routes.agents as agents_route
from audit.receipts import audit_log, verify_chain

PROMPT = "a-distinctive-prompt-text-12345"


class FakeWorkflow:
    def __init__(self):
        self.calls = 0

    def invoke(self, state):
        self.calls += 1
        return {**state, "response": "stub", "execution_status": "completed"}


def run(monkeypatch, client):
    fake = FakeWorkflow()
    monkeypatch.setattr(agents_route, "workflow", fake)
    response = client.post("/agents/execute", json={"prompt": PROMPT})
    return response, fake


def test_workflow_start_records_the_initiator(monkeypatch, authenticated_client):
    response, _ = run(monkeypatch, authenticated_client)
    assert response.status_code == 200
    first = audit_log.get_workflow(response.json()["workflow_id"])[0]

    assert first["event_type"] == "workflow_started"
    assert first["sequence_no"] == 1
    assert first["initiated_by"] == "test-operator"
    assert first["initiator_role"] == "operator"
    assert first["llm_provider"]
    assert first["llm_model"]


def test_prompt_is_hashed_not_stored(monkeypatch, authenticated_client):
    response, _ = run(monkeypatch, authenticated_client)
    receipts = audit_log.get_workflow(response.json()["workflow_id"])

    assert receipts[0]["prompt_hash"] == hashlib.sha256(PROMPT.encode()).hexdigest()
    assert receipts[0]["prompt_chars"] == len(PROMPT)
    assert PROMPT not in json.dumps(receipts)


def test_start_receipt_chain_verifies_and_is_sealed(monkeypatch, authenticated_client):
    response, _ = run(monkeypatch, authenticated_client)
    wf = response.json()["workflow_id"]

    assert verify_chain(audit_log.get_workflow(wf)) == []
    report = authenticated_client.get(f"/audit/{wf}/verify").json()
    assert report["valid"] is True
    assert report["batch_count"] == 1


def test_audit_failure_blocks_the_task(monkeypatch, authenticated_client):
    class BrokenLog:
        def append(self, *args, **kwargs):
            raise RuntimeError("audit store down")

    fake = FakeWorkflow()
    monkeypatch.setattr(agents_route, "workflow", fake)
    monkeypatch.setattr(agents_route, "audit_log", BrokenLog())

    response = authenticated_client.post("/agents/execute", json={"prompt": PROMPT})
    assert response.status_code == 503
    assert fake.calls == 0