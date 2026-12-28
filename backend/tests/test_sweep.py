import os
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock
from uuid import uuid4

import pytest

from audit.anchor_verify import verify_anchors
from audit.batches import BatchStore
from audit.receipts import AuditLog
from audit.sweep import sweep
from audit.verifier import verify_all
from blockchain.anchor_client import AnchorError, InMemoryAnchorClient
from blockchain.anchoring import fetch_anchors
from storage.memory import InMemoryChainStore


def fresh():
    log = AuditLog(store=InMemoryChainStore())
    return log, BatchStore(audit=log, store=InMemoryChainStore()), InMemoryAnchorClient()


def add(log, wf, n=2):
    for _ in range(n):
        log.append(wf, "delegation_issued", {"agent_id": "a", "delegation_id": str(uuid4())})


def later(minutes=10):
    return datetime.now(timezone.utc) + timedelta(minutes=minutes)


def run(log, store, client, **kwargs):
    kwargs.setdefault("now", later())
    return sweep(audit=log, batches=store, anchor_client=client, **kwargs)


def test_idle_workflow_is_sealed_and_anchored():
    log, store, client = fresh()
    add(log, "wf-1")

    summary = run(log, store, client)

    assert (summary["sealed"], summary["anchored_batches"], summary["errors"]) == (1, 1, 0)
    assert client.anchor_count("wf-1") == 1
    assert verify_all(log.get_workflow("wf-1"), store.get_batches("wf-1")) == []


def test_recent_workflow_is_left_alone():
    log, store, client = fresh()
    add(log, "wf-1")

    summary = run(log, store, client, now=datetime.now(timezone.utc))

    assert summary["examined"] == 0
    assert store.get_batches("wf-1") == []


def test_workflow_outside_lookback_is_skipped():
    log, store, client = fresh()
    add(log, "wf-1")

    assert run(log, store, client, now=later(60 * 24 * 10))["examined"] == 0


def test_second_sweep_does_nothing():
    log, store, client = fresh()
    add(log, "wf-1")
    run(log, store, client)

    second = run(log, store, client)

    assert (second["sealed"], second["anchored_batches"], second["errors"]) == (0, 0, 0)
    assert client.anchor_count("wf-1") == 1


def test_new_receipts_get_a_second_batch_that_verifies():
    log, store, client = fresh()
    add(log, "wf-1")
    run(log, store, client)
    add(log, "wf-1", 1)

    summary = run(log, store, client, now=later(20))

    assert (summary["sealed"], summary["anchored_batches"]) == (1, 1)
    assert client.anchor_count("wf-1") == 2
    receipts, batches = log.get_workflow("wf-1"), store.get_batches("wf-1")
    assert verify_all(receipts, batches) == []
    assert verify_anchors(receipts, batches, fetch_anchors(client, "wf-1")) == []


def test_anchoring_is_retried_after_the_chain_recovers():
    class FlakyAnchor(InMemoryAnchorClient):
        down = True

        def anchor_count(self, workflow_id):
            if self.down:
                raise AnchorError("chain down")
            return super().anchor_count(workflow_id)

    log, store, _ = fresh()
    client = FlakyAnchor()
    add(log, "wf-1")

    first = run(log, store, client)
    assert (first["sealed"], first["pending"], first["anchored_batches"]) == (1, 1, 0)

    client.down = False
    second = run(log, store, client)
    assert (second["pending"], second["anchored_batches"]) == (0, 1)
    assert client.anchor_count("wf-1") == 1


def test_one_failing_workflow_does_not_stop_the_others():
    class FailingSeal(BatchStore):
        def seal(self, workflow_id):
            if workflow_id == "wf-bad":
                raise RuntimeError("boom with a secret-detail")
            return super().seal(workflow_id)

    log, _, client = fresh()
    store = FailingSeal(audit=log, store=InMemoryChainStore())
    add(log, "wf-bad")
    add(log, "wf-good")

    summary = run(log, store, client)

    assert (summary["errors"], summary["sealed"]) == (1, 1)
    assert client.anchor_count("wf-good") == 1
    assert "secret-detail" not in str(summary)


def test_sealing_still_happens_when_anchoring_is_disabled():
    log, store, _ = fresh()
    add(log, "wf-1")

    summary = run(log, store, None)

    assert (summary["sealed"], summary["anchored_batches"], summary["pending"]) == (1, 0, 0)
    assert len(store.get_batches("wf-1")) == 1


def test_crashed_workflow_is_sealed_and_still_flagged_as_unfinished():
    log, store, client = fresh()
    log.append("wf-1", "workflow_started", {"lifecycle_version": 1, "initiated_by": "u"})
    add(log, "wf-1", 1)  # the process died here: no workflow_finished

    run(log, store, client)

    receipts, batches = log.get_workflow("wf-1"), store.get_batches("wf-1")
    findings = verify_all(receipts, batches, now=later(60))
    assert {f["code"] for f in findings} == {"WORKFLOW_UNFINISHED"}
    assert verify_anchors(receipts, batches, fetch_anchors(client, "wf-1")) == []


def test_postgres_activity_passes_cutoff_and_returns_results(monkeypatch):
    import storage.postgres as postgres

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=1)
    conn = Mock()
    conn.execute.return_value.fetchall.return_value = [("wf-1", now)]
    monkeypatch.setattr(postgres, "_connect", lambda dsn: nullcontext(conn))

    log = AuditLog(store=postgres.new_receipt_store("unused"))
    assert log.workflow_activity(cutoff) == [("wf-1", now)]
    assert conn.execute.call_args.args[1] == (cutoff,)


@pytest.mark.skipif(os.environ.get("RUN_DB_TESTS") != "1", reason="set RUN_DB_TESTS=1")
def test_postgres_reports_workflow_activity():
    from backend.app.core.config import settings
    from storage.postgres import new_receipt_store

    wf = f"wf-sweep-{uuid4()}"
    log = AuditLog(store=new_receipt_store(settings.DATABASE_URL))
    add(log, wf, 1)

    found = dict(log.workflow_activity(datetime.now(timezone.utc) - timedelta(hours=1)))
    assert wf in found and found[wf].tzinfo is not None