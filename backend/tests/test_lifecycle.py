from datetime import datetime, timedelta, timezone

import backend.app.api.routes.agents as agents_route
from audit.lifecycle import lifecycle_summary, verify_lifecycle
from audit.receipts import audit_log, verify_chain


def receipt(seq, event_type, **fields):
    return {
        "sequence_no": seq,
        "event_type": event_type,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        **fields,
    }


def started(seq=1, **fields):
    return receipt(seq, "workflow_started", lifecycle_version=1, **fields)


def codes(findings):
    return {f["code"] for f in findings}


def later(hours=2):
    return datetime.now(timezone.utc) + timedelta(hours=hours)


class FakeWorkflow:
    def invoke(self, state):
        return {**state, "response": "stub", "execution_status": "completed"}


class FailingWorkflow:
    def invoke(self, state):
        raise RuntimeError("model exploded with a secret-detail-777")


# ------------------------------------------------------------ verifier
def test_untracked_workflows_are_not_checked():
    assert verify_lifecycle([receipt(1, "delegation_issued")], now=later()) == []
    assert lifecycle_summary([])["state"] == "not_tracked"


def test_legacy_start_without_version_is_not_checked():
    legacy = [receipt(1, "workflow_started")]
    assert verify_lifecycle(legacy, now=later(24)) == []
    assert lifecycle_summary(legacy)["state"] == "not_tracked"


def test_recent_unfinished_workflow_is_in_progress_not_a_finding():
    receipts = [started()]
    assert lifecycle_summary(receipts)["state"] == "in_progress"
    assert verify_lifecycle(receipts) == []


def test_old_unfinished_workflow_is_flagged():
    receipts = [started(), receipt(2, "intent")]
    assert lifecycle_summary(receipts, now=later())["state"] == "unfinished"
    assert codes(verify_lifecycle(receipts, now=later())) == {"WORKFLOW_UNFINISHED"}


def test_finished_workflow_is_clean():
    receipts = [started(), receipt(2, "workflow_finished", status="completed")]
    assert lifecycle_summary(receipts, now=later()) == {"state": "finished", "status": "completed"}
    assert verify_lifecycle(receipts, now=later()) == []


def test_duplicate_finish_and_start_are_flagged():
    receipts = [
        started(),
        started(2),
        receipt(3, "workflow_finished", status="completed"),
        receipt(4, "workflow_finished", status="completed"),
    ]
    assert {"DUPLICATE_WORKFLOW_START", "DUPLICATE_WORKFLOW_FINISH"} <= codes(
        verify_lifecycle(receipts)
    )


def test_receipts_after_finish_are_flagged():
    receipts = [
        started(),
        receipt(2, "workflow_finished", status="completed"),
        receipt(3, "intent"),
    ]
    assert codes(verify_lifecycle(receipts)) == {"RECEIPTS_AFTER_FINISH"}


def test_revocation_after_finish_is_allowed():
    receipts = [
        started(),
        receipt(2, "workflow_finished", status="completed"),
        receipt(3, "delegation_revoked"),
    ]
    assert verify_lifecycle(receipts) == []


def test_invalid_start_timestamp_is_flagged():
    bad = started()
    bad["timestamp_utc"] = "not-a-time"
    assert codes(verify_lifecycle([bad])) == {"START_TIMESTAMP_INVALID"}


def test_malformed_receipts_do_not_raise():
    junk = [started(), {"event_type": "workflow_finished"}, {"sequence_no": "x"}, 7, None]
    verify_lifecycle(junk)  # must not raise
    lifecycle_summary(junk)


# --------------------------------------------------------------- route
def run(monkeypatch, workflow, client):
    monkeypatch.setattr(agents_route, "workflow", workflow)
    return client.post("/agents/execute", json={"prompt": "hello"})


def test_successful_run_records_its_finish(monkeypatch, authenticated_client):
    response = run(monkeypatch, FakeWorkflow(), authenticated_client)
    assert response.status_code == 200
    wf = response.json()["workflow_id"]
    receipts = audit_log.get_workflow(wf)

    assert [r["event_type"] for r in receipts] == ["workflow_started", "workflow_finished"]
    assert receipts[0]["lifecycle_version"] == 1
    assert (receipts[1]["status"], receipts[1]["error_type"]) == ("completed", "")
    assert verify_chain(receipts) == []


def test_failed_run_is_recorded_sealed_and_verifies(monkeypatch, authenticated_client):
    seen = {}
    real_append = audit_log.append

    def spy(workflow_id, event_type, fields):
        seen["wf"] = workflow_id
        return real_append(workflow_id, event_type, fields)

    monkeypatch.setattr(agents_route.audit_log, "append", spy, raising=False)
    response = run(monkeypatch, FailingWorkflow(), authenticated_client)

    assert response.status_code == 500
    wf = seen["wf"]
    assert wf in response.json()["detail"]
    assert "secret-detail-777" not in response.text

    receipts = audit_log.get_workflow(wf)
    finish = receipts[-1]
    assert (finish["event_type"], finish["status"], finish["error_type"]) == (
        "workflow_finished", "failed", "RuntimeError",
    )
    assert "secret-detail-777" not in str(receipts)

    report = authenticated_client.get(f"/audit/{wf}/verify").json()
    assert report["valid"] is True
    assert report["lifecycle"] == {"state": "finished", "status": "failed"}
    assert report["batch_count"] == 1


def test_finish_write_failure_returns_503_and_flags_the_workflow(monkeypatch, authenticated_client):
    class FailsOnFinish:
        wf = None

        def append(self, workflow_id, event_type, fields):
            FailsOnFinish.wf = workflow_id
            if event_type == "workflow_finished":
                raise RuntimeError("audit store down")
            return audit_log.append(workflow_id, event_type, fields)

        def get_workflow(self, workflow_id):
            return audit_log.get_workflow(workflow_id)

    monkeypatch.setattr(agents_route, "audit_log", FailsOnFinish())
    response = run(monkeypatch, FakeWorkflow(), authenticated_client)

    assert response.status_code == 503
    receipts = audit_log.get_workflow(FailsOnFinish.wf)
    assert [r["event_type"] for r in receipts] == ["workflow_started"]
    assert codes(verify_lifecycle(receipts, now=later())) == {"WORKFLOW_UNFINISHED"}


def test_verify_endpoint_reports_lifecycle(monkeypatch, authenticated_client):
    response = run(monkeypatch, FakeWorkflow(), authenticated_client)
    assert response.status_code == 200
    wf = response.json()["workflow_id"]
    body = authenticated_client.get(f"/audit/{wf}/verify").json()
    assert body["valid"] is True
    assert body["lifecycle"] == {"state": "finished", "status": "completed"}


def test_deleting_the_finish_receipt_is_caught_by_the_sealed_batch(monkeypatch, authenticated_client):
    response = run(monkeypatch, FakeWorkflow(), authenticated_client)
    assert response.status_code == 200
    wf = response.json()["workflow_id"]
    receipts = authenticated_client.get(f"/audit/{wf}/receipts").json()["receipts"]

    body = authenticated_client.post(
        f"/audit/{wf}/verify-bundle", json={"receipts": receipts[:-1]}
    ).json()
    assert body["valid"] is False
    assert "SEALED_RECEIPTS_MISSING" in body["layers"]["L2"]