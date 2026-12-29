import os
from pathlib import Path
from uuid import uuid4

import psycopg
from cryptography.fernet import Fernet
from psycopg import sql
from psycopg.conninfo import make_conninfo
import pytest

from agents.orchestration import memory_guard
from agents.orchestration.persistent_memory import PersistentMemory
from audit.receipts import AuditConflictError, AuditLog
from authorization.crypto import canonical_bytes, sha256_hex
from storage.agent_memory import PostgresAgentMemoryStore
from storage.postgres import new_receipt_store

pytestmark = pytest.mark.skipif(
    not os.environ.get("LEDGER_ISOLATED_TEST_DSN"),
    reason="set LEDGER_ISOLATED_TEST_DSN to an explicitly isolated PostgreSQL test database",
)


@pytest.fixture
def isolated_schema():
    dsn = os.environ["LEDGER_ISOLATED_TEST_DSN"]
    schema = f"memory_test_{uuid4().hex}"
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    scoped_dsn = make_conninfo(dsn, options=f"-c search_path={schema}")
    try:
        with psycopg.connect(scoped_dsn) as conn:
            conn.execute((Path(__file__).parents[2] / "database" / "schema.sql").read_text())
            conn.execute(
                "INSERT INTO users (username, role, password_hash) VALUES ('owner', 'operator', 'test-only')",
            )
        yield scoped_dsn
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_postgres_memory_and_decisions_survive_new_instances(isolated_schema, monkeypatch):
    log = AuditLog(store=new_receipt_store(isolated_schema))
    monkeypatch.setattr(memory_guard, "audit_log", log)
    content = "Research evidence requires source review."
    log.append("source", "workflow_started", {"initiated_by": "owner"})
    log.append("source", "outcome", {
        "agent_id": "research-agent", "action": "llm.generate", "status": "executed",
        "result_hash": sha256_hex(canonical_bytes({"content": content})),
    })
    memory_guard.record_handoff("source", "research_output", content)
    for recipient in ("analysis-agent", "root-agent"):
        memory_guard.verify_handoff("source", "research_output", content, consumer_id=recipient)
    log.append("source", "workflow_finished", {"status": "completed"})
    key = Fernet.generate_key().decode()
    store = PostgresAgentMemoryStore(isolated_schema)
    service = PersistentMemory(store, log, key)
    memory_id = service.propose("owner", "source", "research_output", content)
    service.approve(memory_id, "reviewer")
    restored = PersistentMemory(
        PostgresAgentMemoryStore(isolated_schema),
        AuditLog(store=new_receipt_store(isolated_schema)), key,
    )
    entry = restored.list_entries("owner", False)[0]
    assert entry["content"] == content
    assert entry["status"] == "approved"
    restored.revoke(memory_id, "owner")
    assert service.list_entries("owner", False)[0]["status"] == "revoked"
    with psycopg.connect(isolated_schema) as conn:
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            conn.execute("DELETE FROM agent_memories WHERE memory_id = %s", (memory_id,))


def test_postgres_audit_head_precondition_prevents_stale_decisions(isolated_schema):
    first = AuditLog(store=new_receipt_store(isolated_schema))
    second = AuditLog(store=new_receipt_store(isolated_schema))
    proposal = first.append("decision", "persistent_memory_proposed", {})
    second.append(
        "decision", "persistent_memory_revoked", {},
        expected_previous_hash=proposal["event_hash"],
    )
    with pytest.raises(AuditConflictError):
        first.append(
            "decision", "persistent_memory_approved", {},
            expected_previous_hash=proposal["event_hash"],
        )
    assert first.get_workflow("decision")[-1]["event_type"] == "persistent_memory_revoked"
