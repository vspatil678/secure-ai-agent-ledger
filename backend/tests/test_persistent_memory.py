import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet

import agents.analysis_agent.agent as analysis_mod
import agents.research_agent.agent as research_mod
import agents.root_agent.agent as root_mod
from agents.orchestration import persistent_memory as memory
from audit.receipts import audit_log
from audit.verifier import verify_all
from auth.tokens import issue_token
from auth.users import User, user_store
from backend.app.api.routes import agents as agents_route
from backend.app.core.config import settings
from storage.agent_memory import InMemoryAgentMemoryStore


@pytest.fixture
def memory_setup(monkeypatch, authenticated_client):
    class Model:
        def invoke(self, prompt):
            if "You are the Research Agent" in prompt:
                return SimpleNamespace(content="Research evidence should be checked against its source.")
            if "You are the Analysis Agent" in prompt:
                return SimpleNamespace(content="The available evidence has limitations.")
            return SimpleNamespace(content="{}")

    for module in (root_mod, research_mod, analysis_mod):
        monkeypatch.setattr(module, "create_llm", lambda config: Model())
    store = InMemoryAgentMemoryStore()
    key = Fernet.generate_key().decode()
    service = memory.PersistentMemory(store, audit_log, key)
    monkeypatch.setattr(settings, "MEMORY_ENABLED", True)
    monkeypatch.setattr(memory, "get_memory_service", lambda: service)
    monkeypatch.setattr(agents_route, "get_memory_service", lambda: service)
    users = {
        name: User(name, role, "") for name, role in (
            ("test-operator", "operator"), ("other-operator", "operator"),
            ("test-admin", "admin"), ("test-viewer", "viewer"),
        )
    }
    monkeypatch.setattr(user_store, "get", users.get)
    return authenticated_client, service, store, key


def actor(name):
    token, _ = issue_token(name)
    return {"Authorization": f"Bearer {token}"}


def remember(client):
    response = client.post("/agents/execute", json={
        "prompt": "Explain evidence limitations", "remember_outputs": True,
    })
    assert response.status_code == 200, response.text
    result = response.json()
    assert len(result["memory_candidates"]) == 2
    return result


def test_memory_is_encrypted_pending_and_requires_different_admin_review(memory_setup):
    client, service, store, key = memory_setup
    result = remember(client)
    memory_id = result["memory_candidates"][0]
    entry = store.get(memory_id)
    assert "Research evidence" not in json.dumps(entry)
    assert "Research evidence" not in json.dumps(audit_log.get_workflow(memory.memory_chain_id(memory_id)))
    assert client.get("/memory").json()["entries"][0]["status"] == "pending"
    assert client.post(f"/memory/{memory_id}/approve").status_code == 403
    assert client.post(
        f"/memory/{memory_id}/approve", headers=actor("test-admin"),
    ).status_code == 200
    restored = memory.PersistentMemory(store, audit_log, key)
    assert restored.list_entries("test-operator", False)[0]["owner"] == "test-operator"
    with pytest.raises(memory.PersistentMemoryError, match="different admin"):
        service.approve(memory_id, "test-operator")


def test_same_role_does_not_grant_another_accounts_memory(memory_setup):
    client, service, _, _ = memory_setup
    result = remember(client)
    memory_id = result["memory_candidates"][0]
    assert client.get("/memory", headers=actor("other-operator")).json()["entries"] == []
    assert client.post(
        f"/memory/{memory_id}/revoke", headers=actor("other-operator"),
    ).status_code == 404
    service.approve(memory_id, "test-admin")
    response = client.post("/agents/execute", headers=actor("other-operator"), json={
        "prompt": "Use stored information", "memory_ids": [memory_id],
    })
    assert response.status_code == 409
    workflow_id = response.json()["detail"]["workflow_id"]
    assert not any(r["event_type"] == "intent" for r in audit_log.get_workflow(workflow_id))
    report = client.get(f"/audit/{workflow_id}/verify").json()
    assert "PERSISTENT_MEMORY_REJECTED" in report["layers"]["L2"]


def test_only_approved_memory_is_used_and_revocation_and_expiry_block_reuse(memory_setup):
    client, service, _, _ = memory_setup
    result = remember(client)
    memory_id = result["memory_candidates"][0]
    request = {"prompt": "Use stored information", "memory_ids": [memory_id]}
    assert client.post("/agents/execute", json=request).status_code == 409
    service.approve(memory_id, "test-admin")
    response = client.post("/agents/execute", json=request)
    assert response.status_code == 200, response.text
    receipts = audit_log.get_workflow(response.json()["workflow_id"])
    consumed = [r for r in receipts if r["event_type"] == "persistent_memory_consumed"]
    assert {r["agent_id"] for r in consumed} == {"research-agent", "analysis-agent", "root-agent"}
    assert verify_all(receipts, []) == []
    assert "Research evidence should be checked" not in json.dumps(receipts)
    service.revoke(memory_id, "test-operator")
    assert client.post("/agents/execute", json=request).status_code == 409
    second = result["memory_candidates"][1]
    service.approve(second, "test-admin")
    service.now = lambda: datetime.now(timezone.utc) + timedelta(days=31)
    assert client.post("/agents/execute", json={
        "prompt": "Use expired information", "memory_ids": [second],
    }).status_code == 409


def test_modified_storage_and_changed_source_are_rejected(memory_setup, monkeypatch):
    client, service, store, _ = memory_setup
    result = remember(client)
    memory_id = result["memory_candidates"][0]
    service.approve(memory_id, "test-admin")
    original_get = store.get

    def altered(identifier):
        entry = original_get(identifier)
        entry["owner"] = "other-operator"
        return entry

    monkeypatch.setattr(store, "get", altered)
    with pytest.raises(memory.PersistentMemoryError, match="integrity"):
        service._validated(memory_id, "other-operator")
    monkeypatch.setattr(store, "get", original_get)
    original_receipts = audit_log.get_workflow

    def changed_source(workflow_id):
        receipts = original_receipts(workflow_id)
        if workflow_id == result["workflow_id"]:
            receipts[0]["initiated_by"] = "other-operator"
        return receipts

    monkeypatch.setattr(audit_log, "get_workflow", changed_source)
    with pytest.raises(memory.PersistentMemoryError, match="source evidence"):
        service._validated(memory_id, "test-operator")


def test_memory_is_opt_in_and_viewers_cannot_change_it(memory_setup):
    client, _, _, _ = memory_setup
    response = client.post("/agents/execute", json={"prompt": "Do not retain this"})
    assert response.status_code == 200
    assert response.json()["memory_candidates"] == []
    assert client.get("/memory").json()["entries"] == []
    assert client.post(
        "/memory/missing/revoke", headers=actor("test-viewer"),
    ).status_code == 403
    assert client.post("/agents/execute", json={
        "prompt": "Invalid selection", "memory_ids": ["not-a-uuid"],
    }).status_code == 422


def test_memory_selection_limit_and_exact_expiry_are_enforced(memory_setup):
    client, service, _, _ = memory_setup
    result = remember(client)
    memory_id = result["memory_candidates"][0]
    request = {"prompt": "Invalid selection", "memory_ids": [memory_id] * 6}
    assert client.post("/agents/execute", json=request).status_code == 422
    request["memory_ids"] = [memory_id] * 2
    assert client.post("/agents/execute", json=request).status_code == 422
    service.approve(memory_id, "test-admin")
    entry = service.store.get(memory_id)
    service.now = lambda: datetime.fromisoformat(entry["expires_at"])
    assert client.post("/agents/execute", json={
        "prompt": "Expiry is exclusive", "memory_ids": [memory_id],
    }).status_code == 409


def test_memory_character_limit_is_enforced_without_truncation(memory_setup, monkeypatch):
    client, _, _, _ = memory_setup
    content = ["x" * memory.MAX_MEMORY_CHARS]

    class Model:
        def invoke(self, prompt):
            return SimpleNamespace(
                content=content[0] if "You are the Research Agent" in prompt else "{}",
            )

    monkeypatch.setattr(research_mod, "create_llm", lambda config: Model())
    remember(client)
    entries = client.get("/memory").json()["entries"]
    research_entry = next(entry for entry in entries if entry["field"] == "research_output")
    assert len(research_entry["content"]) == memory.MAX_MEMORY_CHARS
    content[0] += "x"
    response = client.post("/agents/execute", json={
        "prompt": "Do not truncate oversized memory", "remember_outputs": True,
    })
    assert response.status_code == 409
    assert "memory was not fully saved" in response.json()["detail"]
    assert len(client.get("/memory").json()["entries"]) == 2
