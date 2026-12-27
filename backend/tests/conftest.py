import pytest
from fastapi.testclient import TestClient

from auth.tokens import issue_token
from auth.users import User, user_store
from backend.app.main import app


@pytest.fixture
def authenticated_client(monkeypatch):
    user = User("test-operator", "operator", "")
    monkeypatch.setattr(user_store, "get", lambda username: user if username == user.username else None)
    token, _ = issue_token(user.username)
    with TestClient(app, headers={"Authorization": f"Bearer {token}"}) as client:
        yield client
