from fastapi.testclient import TestClient

import backend.app.api.routes.agents as agents_route
from audit.receipts import audit_log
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


def test_provider_is_selected_per_workflow_and_recorded(monkeypatch, authenticated_client):
    class CapturingWorkflow(FakeWorkflow):
        def __init__(self):
            self.states = []

        def invoke(self, state):
            self.states.append(state)
            return super().invoke(state)

    configured = agents_route.settings.model_copy(update={
        "LLM_PROVIDER": "ollama", "GOOGLE_API_KEY": "test-key", "GEMINI_MODEL": "test-model",
    })
    fake = CapturingWorkflow()
    monkeypatch.setattr(agents_route, "settings", configured)
    monkeypatch.setattr(agents_route, "workflow", fake)

    for selected in ("gemini", "ollama", None):
        body = {"prompt": "hello"}
        if selected is not None:
            body["llm_provider"] = selected
        response = authenticated_client.post("/agents/execute", json=body)
        assert response.status_code == 200
        provider = selected or configured.LLM_PROVIDER
        receipt = audit_log.get_workflow(response.json()["workflow_id"])[0]
        assert receipt["llm_provider"] == provider
        assert receipt["llm_model"] == (
            configured.GEMINI_MODEL if provider == "gemini" else configured.OLLAMA_MODEL
        )
        assert fake.states[-1]["llm_provider"] == provider
        assert "test-key" not in str(fake.states[-1])

    assert configured.LLM_PROVIDER == "ollama"


def test_unconfigured_or_invalid_provider_does_not_start(monkeypatch, authenticated_client):
    class NoWorkflow:
        def invoke(self, state):
            raise AssertionError("workflow must not run")

    configured = agents_route.settings.model_copy(update={"GOOGLE_API_KEY": ""})
    monkeypatch.setattr(agents_route, "settings", configured)
    monkeypatch.setattr(agents_route, "workflow", NoWorkflow())
    response = authenticated_client.post(
        "/agents/execute", json={"prompt": "hello", "llm_provider": "gemini"},
    )
    assert response.status_code == 503
    assert "GOOGLE_API_KEY" in response.json()["detail"]
    response = authenticated_client.post(
        "/agents/execute", json={"prompt": "hello", "llm_provider": "unknown"},
    )
    assert response.status_code == 422