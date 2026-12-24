from unittest.mock import Mock

import pytest

from agents.models.delegation import DelegationRecord
from audit.anchor_verify import unanchored_batches, verify_anchors
from audit.batches import BatchStore
from audit.receipts import AuditLog
from audit.verifier import verify_all
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from authorization.revocation import RevocationList
from blockchain.anchor_client import AnchorError, InMemoryAnchorClient
from blockchain.anchoring import anchor_pending, anchor_workflow_safely, fetch_anchors
from blockchain.besu_client import _submit
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway
from storage.memory import InMemoryChainStore

key_registry.register("root-agent")
WF = "wf-anchor"


def test_submit_uses_legacy_gas_price():
    w3 = Mock()
    w3.eth.get_transaction_count.return_value = 4
    w3.eth.chain_id = 1337
    w3.eth.gas_price = 12
    w3.eth.send_raw_transaction.return_value = b"tx"
    w3.eth.wait_for_transaction_receipt.return_value = {"status": 1}
    account = Mock()
    account.address = "account"
    account.sign_transaction.return_value.raw_transaction = b"signed"
    build_tx = Mock(side_effect=lambda params: params)

    receipt = _submit(w3, account, build_tx)

    build_tx.assert_called_once_with(
        {"from": "account", "nonce": 4, "chainId": 1337, "gasPrice": 12}
    )
    w3.eth.send_raw_transaction.assert_called_once_with(b"signed")
    assert receipt["status"] == 1


def codes(findings):
    return {f["code"] for f in findings}


def run_workflow(log, requests, text="a b"):
    """1 issuance receipt plus 2 receipts (intent, outcome) per request."""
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
                arguments={"text": text},
            )
        )


def build(requests=2, text="a b"):
    log = AuditLog(store=InMemoryChainStore())
    run_workflow(log, requests, text)
    store = BatchStore(audit=log, store=InMemoryChainStore())
    store.seal(WF)
    return log, store


def anchored(log, store):
    client = InMemoryAnchorClient()
    anchor_pending(client, WF, store.get_batches(WF))
    return client


def test_anchor_pending_anchors_all_batches():
    log, store = build()
    run_workflow(log, 1)
    store.seal(WF)
    client = InMemoryAnchorClient()

    tx_hashes = anchor_pending(client, WF, store.get_batches(WF))

    assert len(tx_hashes) == 2
    assert client.anchor_count(WF) == 2


def test_anchoring_is_idempotent():
    log, store = build()
    client = InMemoryAnchorClient()
    assert len(anchor_pending(client, WF, store.get_batches(WF))) == 1
    assert anchor_pending(client, WF, store.get_batches(WF)) == []
    assert client.anchor_count(WF) == 1


def test_contract_rejects_wrong_batch_number():
    _, store = build()
    batch = store.get_batches(WF)[0]
    with pytest.raises(AnchorError):
        InMemoryAnchorClient().anchor_batch({**batch, "batch_no": 2})


def test_contract_rejects_non_contiguous_range():
    log, store = build()
    client = anchored(log, store)
    batch = store.get_batches(WF)[0]
    skipped = {
        **batch,
        "batch_no": 2,
        "first_seq": batch["last_seq"] + 2,
        "last_seq": batch["last_seq"] + 5,
        "previous_batch_root": batch["merkle_root"],
    }
    with pytest.raises(AnchorError):
        client.anchor_batch(skipped)


def test_contract_rejects_previous_root_mismatch():
    log, store = build()
    client = anchored(log, store)
    batch = store.get_batches(WF)[0]
    wrong_parent = {
        **batch,
        "batch_no": 2,
        "first_seq": batch["last_seq"] + 1,
        "last_seq": batch["last_seq"] + 3,
        "previous_batch_root": "ab" * 32,
    }
    with pytest.raises(AnchorError):
        client.anchor_batch(wrong_parent)


def test_clean_workflow_has_no_anchor_findings():
    log, store = build()
    client = anchored(log, store)
    receipts, batches = log.get_workflow(WF), store.get_batches(WF)

    assert verify_all(receipts, batches) == []
    assert verify_anchors(receipts, batches, fetch_anchors(client, WF)) == []


def test_unanchored_batches_are_pending_not_findings():
    log, store = build()
    receipts, batches = log.get_workflow(WF), store.get_batches(WF)

    assert verify_anchors(receipts, batches, []) == []
    assert unanchored_batches(batches, []) == [1]


def test_tail_truncation_detected_by_anchor():
    log, store = build(requests=2)  # 5 receipts
    anchors = fetch_anchors(anchored(log, store), WF)
    truncated = log.get_workflow(WF)[:3]  # drop the newest request

    with_batch = verify_anchors(truncated, store.get_batches(WF), anchors)
    assert "ANCHORED_RECEIPTS_MISSING" in codes(with_batch)

    # The attacker also deletes the local batch record.
    without_batch = verify_anchors(truncated, [], anchors)
    assert {"ANCHORED_BATCH_MISSING_LOCALLY", "ANCHORED_RECEIPTS_MISSING"} <= codes(without_batch)


def test_deleted_newest_local_batch_detected():
    log, store = build()
    run_workflow(log, 1)
    store.seal(WF)
    anchors = fetch_anchors(anchored(log, store), WF)

    remaining = store.get_batches(WF)[:1]  # newest batch deleted locally
    findings = verify_anchors(log.get_workflow(WF), remaining, anchors)

    assert "ANCHORED_BATCH_MISSING_LOCALLY" in codes(findings)
    assert [f["batch_no"] for f in findings if f["code"] == "ANCHORED_BATCH_MISSING_LOCALLY"] == [2]


def test_modified_receipt_detected_by_anchor():
    log, store = build()
    anchors = fetch_anchors(anchored(log, store), WF)
    receipts = log.get_workflow(WF)
    receipts[2]["status"] = "denied"

    findings = verify_anchors(receipts, store.get_batches(WF), anchors)
    assert "ANCHORED_ROOT_MISMATCH" in codes(findings)


def test_self_consistent_forgery_detected_by_anchor():
    log, store = build(text="the genuine request")
    anchors = fetch_anchors(anchored(log, store), WF)

    # An attacker with the signing keys and database admin rights rebuilds the
    # whole workflow: new receipts, new chain, new signed batch.
    forged_log = AuditLog(store=InMemoryChainStore())
    run_workflow(forged_log, 2, text="a completely different request")
    forged_store = BatchStore(audit=forged_log, store=InMemoryChainStore())
    forged_store.seal(WF)
    forged_receipts = forged_log.get_workflow(WF)
    forged_batches = forged_store.get_batches(WF)

    # Every local check passes...
    assert verify_all(forged_receipts, forged_batches) == []
    # ...but the on-chain commitment exposes it.
    findings = verify_anchors(forged_receipts, forged_batches, anchors)
    assert {"ANCHORED_ROOT_MISMATCH", "LOCAL_BATCH_DIFFERS_FROM_ANCHOR"} <= codes(findings)


def test_anchor_failure_does_not_raise():
    class BrokenClient:
        def anchor_count(self, workflow_id):
            raise RuntimeError("chain down")

    _, store = build()
    batches = store.get_batches(WF)

    assert anchor_workflow_safely(BrokenClient(), WF, batches) == {
        "status": "pending",
        "tx_hashes": [],
    }
    assert anchor_workflow_safely(None, WF, batches)["status"] == "disabled"


def test_local_batch_differing_from_anchor_detected():
    log, store = build()
    anchors = fetch_anchors(anchored(log, store), WF)
    altered = [{**b, "merkle_root": "ab" * 32} for b in store.get_batches(WF)]

    findings = verify_anchors(log.get_workflow(WF), altered, anchors)
    assert "LOCAL_BATCH_DIFFERS_FROM_ANCHOR" in codes(findings)