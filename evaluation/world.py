from dataclasses import dataclass
from uuid import uuid4

from agents.models.delegation import DelegationRecord
from audit.batches import BatchStore
from audit.receipts import AuditLog
from authorization.chain import issue_child_delegation
from authorization.delegation_signing import sign_delegation
from authorization.identity import key_registry
from authorization.issuance import issue_and_record_child, record_issuance
from authorization.revocation import RevocationList
from backend.app.core.config import settings
from blockchain.anchor_client import InMemoryAnchorClient
from blockchain.anchoring import anchor_pending, fetch_anchors
from gateway.models import ToolRequest
from gateway.secure_gateway import ToolGateway
from storage.memory import InMemoryChainStore, InMemorySeenStore

for _agent in (
    "root-agent", "research-agent", "research-worker",
    "sub-agent-1", "sub-agent-2", "sub-agent-3", "rogue-agent",
):
    key_registry.register(_agent)

DEFAULT_ACTIONS = ("llm.generate", "text.word_count")


@dataclass
class World:
    receipts: list
    batches: list
    anchors: list


class Env:
    """One isolated workflow with its own log, batches, anchors and gateway."""

    def __init__(self, workflow_id=None, now_fn=None, backend="memory"):
        self.wf = workflow_id or f"wf-eval-{uuid4()}"

        if backend == "postgres":
            from storage.postgres import (
                PostgresRevocationStore,
                PostgresSeenStore,
                new_batch_store,
                new_receipt_store,
            )

            dsn = settings.DATABASE_URL
            receipt_store, batch_store = new_receipt_store(dsn), new_batch_store(dsn)
            self.revocations = RevocationList(store=PostgresRevocationStore(dsn))
            seen = PostgresSeenStore(dsn)
        else:
            receipt_store, batch_store = InMemoryChainStore(), InMemoryChainStore()
            self.revocations = RevocationList()
            seen = InMemorySeenStore()

        self.log = AuditLog(store=receipt_store)
        self.store = BatchStore(audit=self.log, store=batch_store)
        self.anchor_client = InMemoryAnchorClient()
        kwargs = {"now_fn": now_fn} if now_fn else {}
        self.gateway = ToolGateway(
            audit_log=self.log,
            revocations=self.revocations,
            seen_store=seen,
            **kwargs,
        )

    def root_grant(self, agent="research-agent", actions=DEFAULT_ACTIONS, *,
                   record=True, workflow_id=None, **overrides):
        record_ = DelegationRecord(
            workflow_id=workflow_id or self.wf,
            parent_agent_id="root-agent",
            agent_id=agent,
            task="evaluation",
            allowed_actions=list(actions),
            **overrides,
        ).model_dump()
        signed = sign_delegation(record_, "root-agent")
        if record:
            record_issuance(signed, self.log)
        return signed

    def child(self, parent, issuer, agent, actions=("text.word_count",), record=True):
        if record:
            return issue_and_record_child(
                parent, issuer, agent, "evaluation", list(actions), audit=self.log
            )
        return issue_child_delegation(parent, issuer, agent, "evaluation", list(actions))

    def make_request(self, chain, action="text.word_count", text="a b c",
                     request_id=None, workflow_id=None, agent_id=None):
        leaf = chain[-1]
        extra = {"request_id": request_id} if request_id else {}
        return ToolRequest(
            workflow_id=workflow_id or self.wf,
            agent_id=agent_id or leaf["agent_id"],
            delegation=leaf,
            delegation_chain=chain[:-1],
            action=action,
            arguments={"text": text},
            **extra,
        )

    def call(self, chain, **kwargs):
        return self.gateway.execute(self.make_request(chain, **kwargs))

    def seal_and_anchor(self):
        self.store.seal(self.wf)
        anchor_pending(self.anchor_client, self.wf, self.store.get_batches(self.wf))

    def snapshot(self) -> World:
        return World(
            receipts=self.log.get_workflow(self.wf),
            batches=self.store.get_batches(self.wf),
            anchors=fetch_anchors(self.anchor_client, self.wf),
        )


def forge_child(parent, issuer, agent, actions, **overrides):
    """Build a signed child delegation WITHOUT the issuance safety checks."""
    fields = dict(
        workflow_id=parent["workflow_id"],
        parent_agent_id=parent["agent_id"],
        agent_id=agent,
        task="forged",
        allowed_actions=list(actions),
        parent_delegation_id=parent["delegation_id"],
        expires_at_utc=parent["expires_at_utc"],
    )
    fields.update(overrides)
    return sign_delegation(DelegationRecord(**fields).model_dump(), issuer)


def standard_workflow(env, extra_batch=False, text="a b c"):
    """Root grant, sub-delegation, two gateway calls, seal and anchor.

    Produces 8 receipts (1 batch), or 11 receipts (2 batches) with extra_batch.
    """
    parent = env.root_grant()
    child = env.child(parent, "research-agent", "research-worker")
    results = [env.call([parent], text=text), env.call([parent, child], text=text)]
    env.seal_and_anchor()
    if extra_batch:
        results.append(env.call([parent], text=text))
        env.seal_and_anchor()
    return parent, child, results