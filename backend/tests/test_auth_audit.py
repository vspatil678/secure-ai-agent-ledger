import json

import pytest
from fastapi.testclient import TestClient

import backend.app.api.routes.auth as auth_route
from audit.batches import batch_store
from audit.receipts import audit_log
from audit.seal_system import main as seal_system
from audit.system import SYSTEM_AUTH_WORKFLOW
from auth.passwords import hash_password
from auth.tokens import issue_token
from auth.users import User, user_store
from backend.app.core.config import settings
from backend.app.main import app

pytestmark = pytest.mark.real_auth

client = TestClient(app)
PASSWORD = "correct-horse-battery"
HASH = hash_password(PASSWORD)
WRONG = "wrong-password-1"

user_store.put(User("audit-viewer", "viewer", HASH))
user_store.put(User("audit-admin", "admin", HASH))


@pytest.fixture(autouse=True)
def _reset_limiter():
    auth_route.limiter.clear()
    yield
    auth_route.limiter.clear()


def login(username, password=PASSWORD):
    return client.post("/auth/login", json={"username": username, "password": password})


def chain():
    return audit_log.get_workflow(SYSTEM_AUTH_WORKFLOW)


def events(event_type, username):
    return [r for r in chain() if r["event_type"] == event_type and r.get("username") == username]


def headers(username):
    return {"Authorization": f"Bearer {issue_token(username)[0]}"}


def broken(*args, **kwargs):
    raise RuntimeError("audit store down")


def test_successful_login_is_recorded_without_secrets():
    before = len(events("login_succeeded", "audit-viewer"))
    response = login("audit-viewer")
    assert response.status_code == 200

    after = events("login_succeeded", "audit-viewer")
    assert len(after) == before + 1
    assert after[-1]["role"] == "viewer"
    dumped = json.dumps(after[-1])
    assert PASSWORD not in dumped
    assert response.json()["access_token"] not in dumped


def test_failed_logins_are_not_recorded_before_lockout():
    before = len(chain())
    for _ in range(settings.LOGIN_MAX_FAILURES - 1):
        assert login("audit-viewer", WRONG).status_code == 401
    assert len(chain()) == before


def test_lockout_is_recorded_once():
    before = len(events("login_lockout", "audit-viewer"))
    for _ in range(settings.LOGIN_MAX_FAILURES):
        login("audit-viewer", WRONG)
    assert login("audit-viewer").status_code == 429
    login("audit-viewer", WRONG)  # still blocked

    after = events("login_lockout", "audit-viewer")
    assert len(after) == before + 1
    assert after[-1]["failed_attempts"] == settings.LOGIN_MAX_FAILURES


def test_unknown_usernames_are_never_recorded():
    typed = "passw0rd-typed-in-the-wrong-box"
    before = len(chain())
    for _ in range(settings.LOGIN_MAX_FAILURES + 1):
        login(typed, "x" * 12)

    assert len(chain()) == before
    assert typed not in json.dumps(chain())


def test_audit_outage_refuses_sign_in(monkeypatch):
    monkeypatch.setattr(auth_route, "record_system_event", broken)
    response = login("audit-viewer")
    assert response.status_code == 503
    assert "access_token" not in response.json()


def test_audit_outage_does_not_hide_the_lockout(monkeypatch):
    monkeypatch.setattr(auth_route, "record_system_event", broken)
    for _ in range(settings.LOGIN_MAX_FAILURES):
        assert login("audit-viewer", WRONG).status_code == 401
    assert login("audit-viewer").status_code == 429


def test_system_chain_is_admin_only():
    login("audit-admin")  # makes sure the chain exists
    path = f"/audit/{SYSTEM_AUTH_WORKFLOW}"

    assert client.get(f"{path}/receipts", headers=headers("audit-viewer")).status_code == 403
    assert client.get(f"{path}/verify", headers=headers("audit-viewer")).status_code == 403
    assert client.get(f"{path}/receipts", headers=headers("audit-admin")).status_code == 200
    assert client.get("/audit/wf-ordinary/receipts", headers=headers("audit-viewer")).status_code == 200


def test_system_chain_can_be_sealed_and_verifies():
    login("audit-admin")
    seal_system()

    report = client.get(
        f"/audit/{SYSTEM_AUTH_WORKFLOW}/verify", headers=headers("audit-admin")
    ).json()
    assert report["valid"] is True
    assert report["batch_count"] >= 1
    assert report["unsealed_receipts"] == 0


def test_sealing_without_new_events_is_a_noop(capsys):
    login("audit-admin")
    seal_system()
    before = batch_store.get_batches(SYSTEM_AUTH_WORKFLOW)
    capsys.readouterr()

    seal_system()

    assert batch_store.get_batches(SYSTEM_AUTH_WORKFLOW) == before
    assert "nothing new to seal" in capsys.readouterr().out


def test_sealing_failure_is_reported(monkeypatch):
    monkeypatch.setattr(batch_store, "seal", broken)
    with pytest.raises(RuntimeError, match="audit store down"):
        seal_system()