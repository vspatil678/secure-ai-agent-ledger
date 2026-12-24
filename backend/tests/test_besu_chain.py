import os
from uuid import uuid4

import pytest

from agents.models.delegation import DelegationRecord
from audit.anchor_verify import verify_anchors
from audit.batches import BatchStore
from audit.receipts import AuditLog
from audit.verifier import verify_all
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import record_issuance
from authorization.revocation import RevocationList
from backend.app.core.config import settings
from blockchain.anchor_client import AnchorError
from blockchain.anchoring import anchor_pending, fetch_anchors
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway
from storage.memory import InMemoryChainStore

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_CHAIN_TESTS") != "1",
    reason="set RUN_CHAIN_TESTS=1 to run tests against a local Besu node",
)

key_registry.register("root-agent")


@pytest.fixture(scope="module")
def deployed():
    from blockchain.besu_client import BesuAnchorClient, deploy_contract

    address = deploy_contract(settings.BESU_RPC_URL, settings.ANCHOR_PRIVATE_KEY)
    client = BesuAnchorClient(settings.BESU_RPC_URL, settings.ANCHOR_PRIVATE_KEY, address)
    return address, client


def make_workflow(requests=2):
    wf = f"wf-chain-{uuid4()}"
    log = AuditLog(store=InMemoryChainStore())
    delegation = sign_delegation(
        DelegationRecord(
            workflow_id=wf,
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
                workflow_id=wf,
                agent_id="research-agent",
                delegation=delegation,
                action="text.word_count",
                arguments={"text": "a b"},
            )
        )
    store = BatchStore(audit=log, store=InMemoryChainStore())
    store.seal(wf)
    return wf, log, store


def test_anchor_roundtrip_and_verification(deployed):
    _, client = deployed
    wf, log, store = make_workflow()

    assert len(anchor_pending(client, wf, store.get_batches(wf))) == 1
    anchors = fetch_anchors(client, wf)

    assert anchors[0]["merkle_root"] == store.get_batches(wf)[0]["merkle_root"]
    assert verify_all(log.get_workflow(wf), store.get_batches(wf)) == []
    assert verify_anchors(log.get_workflow(wf), store.get_batches(wf), anchors) == []


def test_contract_reverts_wrong_batch_number(deployed):
    _, client = deployed
    wf, _, store = make_workflow()
    batch = store.get_batches(wf)[0]

    with pytest.raises(AnchorError):
        client.anchor_batch({**batch, "batch_no": 2})
    assert client.anchor_count(wf) == 0


def test_anchors_visible_to_a_new_client(deployed):
    from blockchain.besu_client import BesuAnchorClient

    address, client = deployed
    wf, _, store = make_workflow()
    anchor_pending(client, wf, store.get_batches(wf))

    fresh = BesuAnchorClient(settings.BESU_RPC_URL, settings.ANCHOR_PRIVATE_KEY, address)
    assert fresh.anchor_count(wf) == 1