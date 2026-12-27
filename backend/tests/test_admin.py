from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

import backend.app.api.routes.admin as admin_route
from agents.models.delegation import DelegationRecord
from audit.receipts import audit_log
from auth.passwords import hash_password
from auth.tokens import issue_token
from auth.users import User, user_store
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from authorization.revocation import revocation_list
from backend.app.main import app
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway

pytestmark = pytest.mark.real_auth

client = TestClient(app)
key_registry.register("root-agent")
_hash = hash_password("correct-horse-battery")
user_store.put(User("admin-1", "admin", _hash))
user_store.put(User("operator-1", "operator", _hash))


def auth(username):
    return {"Authorization": f"Bearer {issue_token(username)[0]}"}


def issue(workflow_id):
    delegation = sign_delegation(
        DelegationRecord(
            workflow_id=workflow_id,
            parent_agent_id="root-agent",
            agent_id="research-agent",
            task="t",
            allowed_actions=["text.word_count"],
        ).model_dump(),
        "root-agent",
    )
    record_issuance(delegation)
    return delegation


def revoke(delegation_id, workflow_id, user="admin-1", reason="policy_violation"):
    return client.post(
        f"/admin/delegations/{delegation_id}/revoke",
        json={"workflow_id": workflow_id, "reason": reason},
        headers=auth(user),
    )


def test_admin_revocation_blocks_further_use_and_is_audited():
    wf = f"wf-admin-{uuid4()}"
    delegation = issue(wf)
    gateway = ToolGateway()

    def call():
        return gateway.execute(
            ToolRequest(
                workflow_id=wf, agent_id="research-agent", delegation=delegation,
                action="text.word_count", arguments={"text": "a b"},
            )
        )

    assert call().status == "executed"
    response = revoke(delegation["delegation_id"], wf)
    assert response.status_code == 200
    assert response.json()["revoked_by"] == "admin-1"
    assert call().reason_code == "DELEGATION_REVOKED"

    receipt = next(r for r in audit_log.get_workflow(wf) if r["event_type"] == "delegation_revoked")
    assert receipt["revoked_by"] == "admin-1"
    assert receipt["reason"] == "policy_violation"


def test_workflow_still_verifies_after_revocation():
    wf = f"wf-admin-{uuid4()}"
    delegation = issue(wf)
    assert revoke(delegation["delegation_id"], wf).status_code == 200

    report = client.get(f"/audit/{wf}/verify", headers=auth("admin-1")).json()
    assert report["valid"] is True
    assert report["batch_count"] == 1


def test_unknown_delegation_404():
    wf = f"wf-admin-{uuid4()}"
    issue(wf)
    assert revoke("not-a-delegation", wf).status_code == 404


def test_unknown_workflow_404():
    assert revoke("d", f"wf-missing-{uuid4()}").status_code == 404


def test_reason_must_come_from_the_list():
    wf = f"wf-admin-{uuid4()}"
    delegation = issue(wf)
    assert revoke(delegation["delegation_id"], wf, reason="because I said so").status_code == 422


def test_operator_cannot_revoke():
    wf = f"wf-admin-{uuid4()}"
    delegation = issue(wf)
    assert revoke(delegation["delegation_id"], wf, user="operator-1").status_code == 403
    assert revocation_list.is_revoked(delegation["delegation_id"]) is False


def test_revocation_store_failure_changes_nothing(monkeypatch):
    class BrokenRevocations:
        def revoke(self, delegation_id):
            raise RuntimeError("database down")

    wf = f"wf-admin-{uuid4()}"
    delegation = issue(wf)
    before = len(audit_log.get_workflow(wf))
    monkeypatch.setattr(admin_route, "revocation_list", BrokenRevocations())

    assert revoke(delegation["delegation_id"], wf).status_code == 503
    assert len(audit_log.get_workflow(wf)) == before


def test_audit_failure_reports_error_but_revocation_stays(monkeypatch):
    class AppendFails:
        def get_workflow(self, workflow_id):
            return audit_log.get_workflow(workflow_id)

        def append(self, *args, **kwargs):
            raise RuntimeError("audit store down")

    wf = f"wf-admin-{uuid4()}"
    delegation = issue(wf)
    monkeypatch.setattr(admin_route, "audit_log", AppendFails())

    response = revoke(delegation["delegation_id"], wf)
    assert response.status_code == 503
    assert "in effect" in response.json()["detail"]
    assert revocation_list.is_revoked(delegation["delegation_id"]) is True