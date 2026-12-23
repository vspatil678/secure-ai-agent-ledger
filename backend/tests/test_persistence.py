import json
import os
import subprocess
import sys
import threading
from uuid import uuid4

import psycopg
import pytest

from agents.models.delegation import DelegationRecord
from audit.batches import BatchStore
from audit.receipts import AuditLog, verify_chain
from audit.verifier import verify_all
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from authorization.revocation import RevocationList
from backend.app.core.config import settings
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway
from storage.postgres import (
    PostgresRevocationStore,
    PostgresSeenStore,
    new_batch_store,
    new_receipt_store,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_DB_TESTS") != "1",
    reason="set RUN_DB_TESTS=1 to run PostgreSQL tests",
)

key_registry.register("root-agent")


def wf_id():
    return f"wf-db-{uuid4()}"


def new_log():
    return AuditLog(store=new_receipt_store(settings.DATABASE_URL))


def run_gateway_requests(log, workflow_id, n):
    """1 issuance receipt plus 2 receipts (intent, outcome) per request."""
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
    record_issuance(delegation, log)
    gateway = ToolGateway(audit_log=log, revocations=RevocationList())
    for _ in range(n):
        gateway.execute(
            ToolRequest(
                workflow_id=workflow_id,
                agent_id="research-agent",
                delegation=delegation,
                action="text.word_count",
                arguments={"text": "a b"},
            )
        )


def test_receipts_survive_new_store_instance():
    wf = wf_id()
    log1 = new_log()
    run_gateway_requests(log1, wf, 2)

    receipts = new_log().get_workflow(wf)  # a fresh store, as after a restart
    assert [r["sequence_no"] for r in receipts] == [1, 2, 3, 4, 5]
    assert verify_chain(receipts) == []
    assert receipts == log1.get_workflow(wf)


def test_application_receipts_and_batch_survive_restart(tmp_path):
    env = os.environ.copy()
    env.update(
        STORAGE_BACKEND="postgres",
        DATABASE_URL=settings.DATABASE_URL,
        KEY_STORE_DIR=str(tmp_path),
        KEY_PASSPHRASE="",
    )
    workflow_id = wf_id()
    writer = """
import json, sys
from audit.receipts import audit_log
from audit.batches import batch_store
workflow_id = sys.argv[1]
for i in range(3):
    audit_log.append(workflow_id, "test_event", {"number": i})
batch_store.seal(workflow_id)
print(json.dumps({"receipts": audit_log.get_workflow(workflow_id),
                  "batches": batch_store.get_batches(workflow_id)}))
"""
    reader = """
import json, sys
from fastapi.testclient import TestClient
from backend.app.main import app
from audit.receipts import audit_log
from audit.batches import batch_store
workflow_id = sys.argv[1]
client = TestClient(app)
verification = client.get(f"/audit/{workflow_id}/verify")
proof = client.get(f"/audit/{workflow_id}/proof/3")
print(json.dumps({"receipts": audit_log.get_workflow(workflow_id),
                  "batches": batch_store.get_batches(workflow_id),
                  "verify_status": verification.status_code,
                  "verification": verification.json(),
                  "proof_status": proof.status_code, "proof": proof.json()}))
"""

    def run(script):
        result = subprocess.run(
            [sys.executable, "-c", script, workflow_id],
            env=env, capture_output=True, text=True, check=True,
        )
        return json.loads(result.stdout)

    before = run(writer)
    after = run(reader)

    assert len(before["receipts"]) == 3
    assert len(before["batches"]) == 1
    assert after["receipts"] == before["receipts"]
    assert after["batches"] == before["batches"]
    assert after["verify_status"] == 200
    assert after["verification"]["valid"] is True
    assert after["proof_status"] == 200
    assert after["proof"]["verified"] is True


def test_concurrent_appends_keep_one_valid_chain():
    wf = wf_id()
    log = new_log()
    errors = []

    def worker():
        try:
            for _ in range(5):
                log.append(wf, "delegation_issued",
                           {"agent_id": "a", "delegation_id": str(uuid4())})
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    receipts = log.get_workflow(wf)
    assert errors == []
    assert [r["sequence_no"] for r in receipts] == list(range(1, 31))
    assert verify_chain(receipts) == []


def test_app_role_cannot_modify_or_delete_receipts():
    wf = wf_id()
    new_log().append(wf, "delegation_issued", {"agent_id": "a", "delegation_id": "d"})

    statements = [
        ("UPDATE audit_receipts SET record = '{}'::jsonb WHERE workflow_id = %s", (wf,)),
        ("DELETE FROM audit_receipts WHERE workflow_id = %s", (wf,)),
        ("TRUNCATE audit_receipts", None),
    ]
    for statement, params in statements:
        with psycopg.connect(settings.DATABASE_URL, autocommit=True) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement, params)


@pytest.mark.skipif(not settings.DATABASE_ADMIN_URL, reason="DATABASE_ADMIN_URL not set")
def test_trigger_blocks_modification_even_for_admin():
    wf = wf_id()
    new_log().append(wf, "delegation_issued", {"agent_id": "a", "delegation_id": "d"})

    statements = [
        ("UPDATE audit_receipts SET created_at = now() WHERE workflow_id = %s", (wf,)),
        ("DELETE FROM audit_receipts WHERE workflow_id = %s", (wf,)),
        ("TRUNCATE audit_receipts", None),
    ]
    with psycopg.connect(settings.DATABASE_ADMIN_URL, autocommit=True) as conn:
        for statement, params in statements:
            with pytest.raises(psycopg.errors.RaiseException):
                conn.execute(statement, params)


def test_revocation_persists():
    delegation_id = str(uuid4())
    PostgresRevocationStore(settings.DATABASE_URL).revoke(delegation_id)

    fresh = RevocationList(store=PostgresRevocationStore(settings.DATABASE_URL))
    assert fresh.is_revoked(delegation_id) is True
    assert fresh.is_revoked(str(uuid4())) is False


def test_replay_state_persists():
    key = (str(uuid4()), str(uuid4()))
    assert PostgresSeenStore(settings.DATABASE_URL).mark_seen(key) is True
    assert PostgresSeenStore(settings.DATABASE_URL).mark_seen(key) is False


def test_sealed_batches_persist_and_chain():
    wf = wf_id()
    audit = new_log()
    run_gateway_requests(audit, wf, 2)

    store1 = BatchStore(audit=audit, store=new_batch_store(settings.DATABASE_URL))
    b1 = store1.seal(wf)

    store2 = BatchStore(audit=audit, store=new_batch_store(settings.DATABASE_URL))
    assert store2.get_batches(wf) == [b1]
    assert store2.seal(wf) is None

    run_gateway_requests(audit, wf, 1)
    b2 = store2.seal(wf)
    assert b2["batch_no"] == 2
    assert b2["previous_batch_root"] == b1["merkle_root"]
    assert verify_all(audit.get_workflow(wf), store2.get_batches(wf)) == []