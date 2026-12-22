from agents.models.delegation import DelegationRecord
from audit.batches import (
    BatchStore,
    verify_batch,
    verify_batch_sequence,
    verify_receipt_proof,
)
from audit.receipts import AuditLog, verify_chain
from audit.verifier import verify_all
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from authorization.revocation import RevocationList
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway

key_registry.register("root-agent")
WF = "wf-b"


def codes(findings):
    return {f["code"] for f in findings}


def run(requests, log=None):
    """Run N gateway requests (2 receipts each) plus 1 issuance receipt first."""
    log = log if log is not None else AuditLog()
    delegation = sign_delegation(
        DelegationRecord(
            workflow_id=WF,
            parent_agent_id="root-agent",
            agent_id="research-agent",
            task="t",
            allowed_actions=["text.word_count"],
        ).model_dump(),
        "root-agent",
    )
    record_issuance(delegation, log)
    gateway = ToolGateway(audit_log=log, revocations=RevocationList())
    for _ in range(requests):
        gateway.execute(
            ToolRequest(
                workflow_id=WF,
                agent_id="research-agent",
                delegation=delegation,
                action="text.word_count",
                arguments={"text": "a b"},
            )
        )
    return log


def test_sealed_workflow_verifies_cleanly():
    log = run(2)  # 5 receipts
    store = BatchStore(audit=log)
    batch = store.seal(WF)

    assert batch["batch_no"] == 1
    assert (batch["first_seq"], batch["last_seq"], batch["leaf_count"]) == (1, 5, 5)
    assert verify_all(log.get_workflow(WF), store.get_batches(WF)) == []


def test_second_batch_links_to_first():
    log = run(1)
    store = BatchStore(audit=log)
    b1 = store.seal(WF)
    assert store.seal(WF) is None  # nothing new

    run(1, log=log)  # adds 1 issuance + 2 receipts
    b2 = store.seal(WF)

    assert b2["batch_no"] == 2
    assert b2["first_seq"] == b1["last_seq"] + 1
    assert b2["previous_batch_root"] == b1["merkle_root"]
    assert verify_batch_sequence(store.get_batches(WF)) == []


def test_modified_receipt_after_sealing_detected():
    log = run(1)
    store = BatchStore(audit=log)
    batch = store.seal(WF)

    receipts = log.get_workflow(WF)
    receipts[2]["status"] = "denied"
    assert "MERKLE_ROOT_MISMATCH" in codes(verify_batch(batch, receipts))


def test_tail_truncation_detected_against_sealed_commitment():
    log = run(2)  # 5 receipts
    store = BatchStore(audit=log)
    anchored = store.seal(WF)  # stands in for a commitment held outside the log

    truncated = log.get_workflow(WF)[:3]  # drop the newest complete request
    assert verify_chain(truncated) == []  # the hash chain alone cannot see it
    assert "SEALED_RECEIPTS_MISSING" in codes(verify_batch(anchored, truncated))


def test_forged_batch_detected():
    log = run(1)
    batch = BatchStore(audit=log).seal(WF)
    forged = {**batch, "merkle_root": "ab" * 32}
    assert codes(verify_batch(forged, log.get_workflow(WF))) == {"BATCH_SIGNATURE_INVALID"}


def test_deleted_first_batch_detected():
    log = run(1)
    store = BatchStore(audit=log)
    store.seal(WF)
    run(1, log=log)
    store.seal(WF)

    remaining = store.get_batches(WF)[1:]
    assert "BATCH_SEQUENCE_GAP" in codes(verify_batch_sequence(remaining))


def test_inclusion_proof_verifies_externally():
    log = run(2)
    store = BatchStore(audit=log)
    batch = store.seal(WF)

    result = store.prove(WF, 3)
    assert result["verified"] is True
    assert verify_receipt_proof(result["receipt"], result["proof"], batch["merkle_root"])


def test_inclusion_proof_fails_for_modified_receipt():
    log = run(2)
    store = BatchStore(audit=log)
    batch = store.seal(WF)

    result = store.prove(WF, 3)
    modified = {**result["receipt"], "status": "denied"}
    assert verify_receipt_proof(modified, result["proof"], batch["merkle_root"]) is False


def test_unknown_sequence_has_no_proof():
    log = run(1)
    store = BatchStore(audit=log)
    store.seal(WF)
    assert store.prove(WF, 999) is None