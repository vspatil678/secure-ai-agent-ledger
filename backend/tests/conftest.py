import pytest
from fastapi.testclient import TestClient

from auth.tokens import issue_token
from auth.users import User, user_store
from backend.app.main import app
from backend.app.api.routes import audit as audit_route
from gateway.models import ToolResult
from gateway.secure_gateway import ToolGateway


@pytest.fixture(autouse=True, scope="module")
def isolate_tool_execution(request):
    """Existing unit tests use an in-process tool double, never a live service."""
    if request.node.get_closest_marker("real_observer"):
        yield
        return

    def execute_local(gateway, tool_request, intent_event_id):
        tool = gateway._registry.get(tool_request.action)
        try:
            return ToolResult(status="executed", output=tool(tool_request.arguments))
        except ValueError:
            return ToolResult(status="error", reason_code="INVALID_ARGUMENTS")
        except Exception:
            return ToolResult(status="error", reason_code="TOOL_ERROR")

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(ToolGateway, "_execute_observed", execute_local)
        yield


@pytest.fixture(autouse=True, scope="module")
def isolate_independent_verification(request):
    if request.node.get_closest_marker("real_verifier"):
        yield
        return
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(audit_route, "_independent_check", lambda *args: None)
        yield


@pytest.fixture
def authenticated_client(monkeypatch):
    user = User("test-operator", "operator", "")
    monkeypatch.setattr(user_store, "get", lambda username: user if username == user.username else None)
    token, _ = issue_token(user.username)
    with TestClient(app, headers={"Authorization": f"Bearer {token}"}) as client:
        yield client
