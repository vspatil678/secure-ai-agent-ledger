from fastapi.testclient import TestClient

import backend.app.api.routes.agents as agents_route
from backend.app.main import app

client = TestClient(app)


class FakeWorkflow:
    def invoke(self, state):
        return {
            **state,
            "response": "stub response",
            "execution_status": "completed",
        }


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_execute_agent(monkeypatch, authenticated_client):
    monkeypatch.setattr(agents_route, "workflow", FakeWorkflow())

    response = authenticated_client.post("/agents/execute", json={"prompt": "hello"})

    assert response.status_code == 200
    body = response.json()
    assert body["workflow_id"]
    assert body["execution_status"] == "completed"
    assert body["response"] == "stub response"
    assert body["anchor_status"] == "disabled"


def test_empty_prompt_rejected(authenticated_client):
    response = authenticated_client.post("/agents/execute", json={"prompt": ""})
    assert response.status_code == 422