import re
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient

import auth.deps as auth_deps
import backend.app.api.routes.agents as agents_route
import backend.app.api.routes.auth as auth_route
from auth.passwords import hash_password, verify_password
from auth.ratelimit import LoginLimiter
from auth.tokens import ALGORITHM, AUDIENCE, issue_token
from auth.users import InMemoryUserStore, User, user_store
from backend.app.api.routes.auth import limiter
from backend.app.core.config import settings
from backend.app.main import app

pytestmark = pytest.mark.real_auth

client = TestClient(app)
PASSWORD = "correct-horse-battery"
HASH = hash_password(PASSWORD)
PUBLIC = {"/health", "/auth/login"}

for _name, _role in (("viewer-1", "viewer"), ("operator-1", "operator"), ("admin-1", "admin")):
    user_store.put(User(_name, _role, HASH))
user_store.put(User("disabled-1", "admin", HASH, disabled=True))


@pytest.fixture(autouse=True)
def _reset_limiter():
    limiter.clear()
    yield
    limiter.clear()


@pytest.fixture
def mock_ledger_users(monkeypatch):
    store = InMemoryUserStore()
    for role in ("viewer", "operator", "admin"):
        store.put(User(f"ledger-{role}", role, HASH))
    monkeypatch.setattr(auth_route, "user_store", store)
    monkeypatch.setattr(auth_deps, "user_store", store)
    return store


def login(username, password=PASSWORD):
    return client.post("/auth/login", json={"username": username, "password": password})


def auth(username):
    token, _ = issue_token(username)
    return {"Authorization": f"Bearer {token}"}


def claims(sub="viewer-1", **overrides):
    now = datetime.now(timezone.utc)
    base = {
        "sub": sub, "iss": settings.AUTH_JWT_ISSUER, "aud": AUDIENCE,
        "iat": now, "exp": now + timedelta(minutes=5),
    }
    base.update(overrides)
    return base


def me(token):
    return client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})


def test_password_hash_roundtrip():
    assert verify_password(PASSWORD, HASH) is True
    assert verify_password("wrong-password-1", HASH) is False
    assert hash_password(PASSWORD) != HASH  # random salt


def test_short_password_refused():
    with pytest.raises(ValueError):
        hash_password("short")


def test_malformed_stored_hash_fails():
    for bad in ["", "plaintext", "scrypt$1$2", "scrypt$99999999$8$1$AAAA$AAAA", "md5$16384$8$1$AA$AA"]:
        assert verify_password(PASSWORD, bad) is False


def test_login_success():
    response = login("operator-1")
    body = response.json()
    assert response.status_code == 200
    assert body["role"] == "operator"
    assert body["expires_in"] == settings.AUTH_TOKEN_TTL_MINUTES * 60
    assert response.headers["cache-control"] == "no-store"
    assert me(body["access_token"]).json() == {"username": "operator-1", "role": "operator"}


@pytest.mark.parametrize("role", ("viewer", "operator", "admin"))
def test_mock_ledger_users_can_authenticate(mock_ledger_users, role):
    username = f"ledger-{role}"
    response = login(username)
    assert response.status_code == 200
    assert response.json()["role"] == role
    assert me(response.json()["access_token"]).json() == {"username": username, "role": role}


def test_login_failures_are_indistinguishable():
    wrong = login("viewer-1", "wrong-password-1")
    unknown = login("nobody-here", "wrong-password-1")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_disabled_user_cannot_login():
    assert login("disabled-1").status_code == 401


def test_lockout_after_repeated_failures():
    for _ in range(settings.LOGIN_MAX_FAILURES):
        assert login("viewer-1", "wrong-password-1").status_code == 401
    blocked = login("viewer-1")  # correct password, still locked out
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1


def test_limiter_window_expires():
    clock = [1000.0]
    limiter_ = LoginLimiter(2, 60, now_fn=lambda: clock[0])
    key = ("ip", "user")
    limiter_.record_failure(key)
    limiter_.record_failure(key)
    assert limiter_.blocked_for(key) > 0
    clock[0] += 61
    assert limiter_.blocked_for(key) == 0


def _protected_routes():
    for path, operations in app.openapi()["paths"].items():
        if path not in PUBLIC:
            for method in operations:
                if method.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                    yield method.upper(), re.sub(r"\{[^}]+\}", "1", path)


@pytest.mark.parametrize("method,path", sorted(set(_protected_routes())))
def test_unauthenticated_request_rejected(method, path):
    response = client.request(method, path, json={} if method == "POST" else None)
    assert response.status_code == 401, (method, path)


def test_bad_authorization_headers_rejected():
    for value in ["Bearer garbage", "Bearer ", "Basic dXNlcjpwYXNz", "garbage"]:
        response = client.get("/auth/me", headers={"Authorization": value})
        assert response.status_code == 401, value


def test_expired_token_rejected():
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        claims(iat=now - timedelta(minutes=10), exp=now - timedelta(minutes=5)),
        settings.AUTH_JWT_SECRET, algorithm=ALGORITHM,
    )
    assert me(token).status_code == 401


def test_token_with_wrong_signature_rejected():
    token = jwt.encode(claims(), "another-secret-" + "y" * 32, algorithm=ALGORITHM)
    assert me(token).status_code == 401


def test_alg_none_token_rejected():
    token = jwt.encode(claims(), None, algorithm="none")
    assert me(token).status_code == 401


def test_wrong_audience_rejected():
    token = jwt.encode(claims(aud="someone-else"), settings.AUTH_JWT_SECRET, algorithm=ALGORITHM)
    assert me(token).status_code == 401


def test_token_for_unknown_user_rejected():
    assert me(issue_token("ghost-user")[0]).status_code == 401


def test_disabling_user_invalidates_existing_token():
    token, _ = issue_token("viewer-1")
    assert me(token).status_code == 200
    user_store.put(User("viewer-1", "viewer", HASH, disabled=True))
    try:
        assert me(token).status_code == 401
    finally:
        user_store.put(User("viewer-1", "viewer", HASH))


def test_role_claim_in_token_is_ignored():
    token = jwt.encode(claims(role="admin"), settings.AUTH_JWT_SECRET, algorithm=ALGORITHM)
    response = client.post(
        "/admin/delegations/d/revoke",
        json={"workflow_id": "w", "reason": "other"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 403


def test_viewer_permissions():
    headers = auth("viewer-1")
    assert client.get("/audit/wf-none/receipts", headers=headers).status_code == 200
    assert client.post("/agents/execute", json={"prompt": "hi"}, headers=headers).status_code == 403
    revoke = client.post(
        "/admin/delegations/d/revoke", json={"workflow_id": "w", "reason": "other"}, headers=headers
    )
    assert revoke.status_code == 403


def test_operator_can_run_but_not_revoke(monkeypatch):
    class FakeWorkflow:
        def invoke(self, state):
            return {**state, "response": "stub", "execution_status": "completed"}

    monkeypatch.setattr(agents_route, "workflow", FakeWorkflow())
    headers = auth("operator-1")
    assert client.post("/agents/execute", json={"prompt": "hi"}, headers=headers).status_code == 200
    revoke = client.post(
        "/admin/delegations/d/revoke", json={"workflow_id": "w", "reason": "other"}, headers=headers
    )
    assert revoke.status_code == 403