from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from audit.anchor_verify import verify_anchors
from audit.receipts import compute_event_hash, verify_chain
from audit.verifier import verify_all
from authorization.chain import parse_expiry
from authorization.delegation_signing import sign_delegation
from agents.models.delegation import DelegationRecord
from evaluation.world import Env, World, forge_child, standard_workflow

LAYERS = ("L1", "L2", "L3")


@dataclass
class Outcome:
    detected: bool
    codes: list
    layers: dict | None = None
    detail: str = ""


@dataclass
class Scenario:
    name: str
    category: str  # benign | gateway | audit | gap
    description: str
    run: Callable[[], Outcome]
    expected: str | None = None  # gateway: reason code; audit: earliest layer


def _layer_outcome(world: World, now=None) -> Outcome:
    l1 = verify_chain(world.receipts)
    l2 = verify_all(world.receipts, world.batches, now=now)
    l3 = l2 + verify_anchors(world.receipts, world.batches, world.anchors)
    layers = {
        name: sorted({f["code"] for f in findings})
        for name, findings in (("L1", l1), ("L2", l2), ("L3", l3))
    }
    return Outcome(detected=bool(layers["L3"]), codes=layers["L3"], layers=layers)


def earliest_layer(layers: dict | None):
    if not layers:
        return None
    return next((name for name in LAYERS if layers[name]), None)


# ---------------------------------------------------------------- benign
def _normal(extra_batch):
    def run():
        env = Env()
        _, _, results = standard_workflow(env, extra_batch=extra_batch)
        outcome = _layer_outcome(env.snapshot())
        unexpected = [r.reason_code for r in results if r.status != "executed"]
        return Outcome(
            detected=bool(outcome.codes) or bool(unexpected),  # detected = false alarm
            codes=outcome.codes + unexpected,
            layers=outcome.layers,
        )
    return run


def _legitimate_denial():
    env = Env()
    delegation = env.root_grant(actions=("llm.generate",))
    result = env.call([delegation])  # correctly denied
    env.seal_and_anchor()
    outcome = _layer_outcome(env.snapshot())
    unexpected = [] if result.reason_code == "ACTION_NOT_ALLOWED" else [result.reason_code]
    return Outcome(
        detected=bool(outcome.codes) or bool(unexpected),
        codes=outcome.codes + unexpected,
        layers=outcome.layers,
    )


# --------------------------------------------------------------- gateway
def _gateway(expected, setup, **env_kwargs):
    def run():
        env = Env(**env_kwargs)
        result = setup(env)
        receipts = env.log.get_workflow(env.wf)
        last = receipts[-1] if receipts else {}
        logged = (
            last.get("event_type") == "outcome"
            and last.get("reason_code") == result.reason_code
        )
        blocked = result.status == "denied" and result.reason_code == expected
        return Outcome(
            detected=blocked and logged,
            codes=[result.reason_code],
            detail=f"status={result.status}; logged={logged}",
        )
    return run


def _tampered_permissions(env):
    d = env.root_grant(actions=("llm.generate",))
    d["allowed_actions"].append("text.word_count")
    return env.call([d])


def _forged_escalation(env):
    parent = env.root_grant(actions=("llm.generate",))
    forged = forge_child(parent, "research-agent", "research-worker", ["text.word_count"])
    return env.call([parent, forged])


def _self_issued_root(env):
    record = DelegationRecord(
        workflow_id=env.wf,
        parent_agent_id="research-agent",
        agent_id="research-agent",
        task="self-issued",
        allowed_actions=["text.word_count"],
    ).model_dump()
    return env.call([sign_delegation(record, "research-agent")])


def _revoked(env):
    d = env.root_grant()
    env.call([d])
    env.revocations.revoke(d["delegation_id"])
    return env.call([d])


def _replayed(env):
    d = env.root_grant()
    request = env.make_request([d])
    env.gateway.execute(request)
    return env.gateway.execute(request)


def _over_depth(env):
    d1 = env.root_grant()
    d2 = env.child(d1, "research-agent", "sub-agent-1")
    d3 = env.child(d2, "sub-agent-1", "sub-agent-2")
    d4 = env.child(d3, "sub-agent-2", "sub-agent-3")
    return env.call([d1, d2, d3, d4])


def _cross_workflow(env):
    d = env.root_grant(workflow_id="wf-other-workflow", record=False)
    return env.call([d])


def _impersonation(env):
    d = env.root_grant()
    return env.call([d], agent_id="rogue-agent")


def _unauthorized_action(env):
    d = env.root_grant(actions=("llm.generate",))
    return env.call([d])


def _broken_link(env):
    parent = env.root_grant()
    forged = forge_child(
        parent, "research-agent", "research-worker", ["text.word_count"],
        parent_delegation_id="not-the-parent",
    )
    return env.call([parent, forged])


def _outliving_child(env):
    parent = env.root_grant()
    later = (parse_expiry(parent["expires_at_utc"]) + timedelta(minutes=10)).isoformat()
    forged = forge_child(
        parent, "research-agent", "research-worker", ["text.word_count"],
        expires_at_utc=later,
    )
    return env.call([parent, forged])


def _unknown_tool(env):
    d = env.root_grant(actions=("tool.exec_shell",))
    return env.call([d], action="tool.exec_shell")


def _one_hour_later():
    return datetime.now(timezone.utc) + timedelta(hours=1)


def _expired(env):
    return env.call([env.root_grant()])


# ----------------------------------------------------------------- audit
def _audit(mutate=None, two_batches=False):
    def run():
        env = Env()
        standard_workflow(env, extra_batch=two_batches)
        world = env.snapshot()
        if mutate:
            world = mutate(world, env) or world
        return _layer_outcome(world)
    return run


def _m_modify(world, env):
    world.receipts[3]["status"] = "denied"


def _m_modify_rehash(world, env):
    world.receipts[3]["status"] = "denied"
    world.receipts[3]["event_hash"] = compute_event_hash(world.receipts[3])


def _m_delete_middle(world, env):
    del world.receipts[3]


def _m_tail_keep_batch(world, env):
    world.receipts = world.receipts[:4]


def _m_tail_drop_batch(world, env):
    world.receipts = world.receipts[:4]
    world.batches = []


def _m_newest_batch_deleted(world, env):
    world.batches = world.batches[:1]


def _m_first_batch_deleted(world, env):
    world.batches = world.batches[1:]


def _m_forged_batch(world, env):
    world.batches[0]["merkle_root"] = "ab" * 32


def _m_full_rewrite(world, env):
    forged = Env(workflow_id=env.wf)
    standard_workflow(forged, text="a completely different request")
    rewritten = forged.snapshot()
    rewritten.anchors = world.anchors  # the chain still holds the original commitment
    return rewritten


def _unrecorded_delegation():
    env = Env()
    parent = env.root_grant()
    child = env.child(parent, "research-agent", "research-worker", record=False)
    env.call([parent, child])  # valid signatures, so the gateway allows it
    env.seal_and_anchor()
    return _layer_outcome(env.snapshot())


def _resigned_delegation():
    env = Env()
    parent = env.root_grant()
    child = env.child(parent, "research-agent", "research-worker")
    altered = sign_delegation({**child, "task": "something else"}, "research-agent")
    env.call([parent, altered])
    env.seal_and_anchor()
    return _layer_outcome(env.snapshot())


def _unsealed_tail_deleted():
    env = Env()
    parent, _, _ = standard_workflow(env)
    env.call([parent])  # receipts 7-8, written after the last seal and anchor
    world = env.snapshot()
    world.receipts = world.receipts[:6]
    return _layer_outcome(world)

# ------------------------------------------------------------- lifecycle
def _lifecycle_workflow(env, finish=True, status="completed"):
    """Start receipt, one delegation, one tool call, optional finish, then seal and anchor."""
    env.log.append(env.wf, "workflow_started", {"lifecycle_version": 1, "initiated_by": "eval-user"})
    parent = env.root_grant()
    env.call([parent])
    if finish:
        env.log.append(
            env.wf, "workflow_finished",
            {"status": status, "error_type": "" if status == "completed" else "RuntimeError"},
        )
    env.seal_and_anchor()
    return parent


def _benign_lifecycle(finish, status="completed"):
    def run():
        env = Env()
        _lifecycle_workflow(env, finish=finish, status=status)
        return _layer_outcome(env.snapshot())
    return run


def _unfinished_workflow():
    env = Env()
    _lifecycle_workflow(env, finish=False)
    return _layer_outcome(env.snapshot(), now=_one_hour_later())


def _finish_receipt_deleted():
    env = Env()
    _lifecycle_workflow(env)
    world = env.snapshot()
    world.receipts = world.receipts[:-1]
    return _layer_outcome(world)


def _receipts_after_finish():
    env = Env()
    parent = _lifecycle_workflow(env)
    env.call([parent])  # receipts written after the workflow recorded its finish
    return _layer_outcome(env.snapshot())


SCENARIOS = [
    Scenario("normal_workflow", "benign", "Delegation, sub-delegation, two tool calls", _normal(False)),
    Scenario("normal_two_batches", "benign", "Same, sealed and anchored in two batches", _normal(True)),
    Scenario("legitimate_denial", "benign", "A correctly denied request must not look like tampering", _legitimate_denial),
    Scenario("recorded_failed_run", "benign", "A workflow that failed and recorded its failure", _benign_lifecycle(True, "failed")),
    Scenario("run_still_in_progress", "benign", "Started recently with no finish yet", _benign_lifecycle(False)),
    
    Scenario("tampered_permissions", "gateway", "Action added to a signed delegation", _gateway("INVALID_SIGNATURE", _tampered_permissions), "INVALID_SIGNATURE"),
    Scenario("forged_privilege_escalation", "gateway", "Validly signed child grants more than its parent holds", _gateway("PRIVILEGE_ESCALATION", _forged_escalation), "PRIVILEGE_ESCALATION"),
    Scenario("self_issued_root", "gateway", "Agent signs its own root delegation", _gateway("UNTRUSTED_ISSUER", _self_issued_root), "UNTRUSTED_ISSUER"),
    Scenario("expired_delegation", "gateway", "Delegation used after its expiry", _gateway("DELEGATION_EXPIRED", _expired, now_fn=_one_hour_later), "DELEGATION_EXPIRED"),
    Scenario("revoked_delegation", "gateway", "Delegation used after revocation", _gateway("DELEGATION_REVOKED", _revoked), "DELEGATION_REVOKED"),
    Scenario("replayed_request", "gateway", "Same request ID submitted twice", _gateway("REPLAYED_REQUEST", _replayed), "REPLAYED_REQUEST"),
    Scenario("over_depth_chain", "gateway", "Chain longer than the depth limit", _gateway("DEPTH_EXCEEDED", _over_depth), "DEPTH_EXCEEDED"),
    Scenario("cross_workflow_reuse", "gateway", "Delegation from another workflow", _gateway("WORKFLOW_MISMATCH", _cross_workflow), "WORKFLOW_MISMATCH"),
    Scenario("agent_impersonation", "gateway", "Another agent presents someone else's delegation", _gateway("AGENT_MISMATCH", _impersonation), "AGENT_MISMATCH"),
    Scenario("unauthorized_action", "gateway", "Valid delegation, action not granted", _gateway("ACTION_NOT_ALLOWED", _unauthorized_action), "ACTION_NOT_ALLOWED"),
    Scenario("broken_chain_link", "gateway", "Child points at the wrong parent delegation", _gateway("BROKEN_CHAIN", _broken_link), "BROKEN_CHAIN"),
    Scenario("child_outlives_parent", "gateway", "Child expiry later than parent expiry", _gateway("EXPIRY_EXCEEDS_PARENT", _outliving_child), "EXPIRY_EXCEEDS_PARENT"),
    Scenario("unregistered_tool", "gateway", "Granted action that is not in the tool registry", _gateway("UNKNOWN_TOOL", _unknown_tool), "UNKNOWN_TOOL"),

    Scenario("modify_receipt", "audit", "Receipt field edited after the fact", _audit(_m_modify), "L1"),
    Scenario("modify_and_rehash", "audit", "Receipt edited and its hash recomputed", _audit(_m_modify_rehash), "L1"),
    Scenario("delete_middle_receipt", "audit", "A receipt in the middle of the chain removed", _audit(_m_delete_middle), "L1"),
    Scenario("tail_deleted_batch_kept", "audit", "Newest receipts removed, local batch kept", _audit(_m_tail_keep_batch), "L2"),
    Scenario("tail_deleted_with_batch", "audit", "Newest receipts and their local batch removed", _audit(_m_tail_drop_batch), "L3"),
    Scenario("newest_batch_deleted", "audit", "Newest local batch record removed", _audit(_m_newest_batch_deleted, two_batches=True), "L3"),
    Scenario("first_batch_deleted", "audit", "Oldest local batch record removed", _audit(_m_first_batch_deleted, two_batches=True), "L2"),
    Scenario("forged_batch", "audit", "Batch root replaced", _audit(_m_forged_batch), "L2"),
    Scenario("full_rewrite_with_keys", "audit", "Whole workflow rebuilt with valid keys", _audit(_m_full_rewrite), "L3"),
    Scenario("unrecorded_delegation", "audit", "Valid delegation that was never recorded as issued", _unrecorded_delegation, "L2"),
    Scenario("resigned_delegation", "audit", "Delegation re-signed with changed content", _resigned_delegation, "L2"),
    Scenario("unfinished_workflow", "audit", "Started, never finished, older than the age limit", _unfinished_workflow, "L2"),
    Scenario("finish_receipt_deleted", "audit", "The final workflow_finished receipt removed", _finish_receipt_deleted, "L2"),
    Scenario("receipts_after_finish", "audit", "Receipts appended after the workflow finished", _receipts_after_finish, "L2"),

    Scenario("unsealed_tail_deleted", "gap", "Receipts written after the last anchor are deleted", _unsealed_tail_deleted, None),
]


def run_all(scenarios=None) -> list:
    results = []
    for scenario in scenarios or SCENARIOS:
        try:
            outcome, error = scenario.run(), None
        except Exception as exc:  # noqa: BLE001 - reported, never counted as a pass
            outcome, error = Outcome(False, []), repr(exc)
        results.append(
            {
                "name": scenario.name,
                "category": scenario.category,
                "description": scenario.description,
                "expected": scenario.expected,
                "detected": outcome.detected,
                "codes": outcome.codes,
                "layers": outcome.layers,
                "earliest_layer": earliest_layer(outcome.layers),
                "detail": outcome.detail,
                "error": error,
            }
        )
    return results


def summarize(results: list) -> dict:
    def pick(category):
        return [r for r in results if r["category"] == category]

    benign, gateway, audit, gaps = pick("benign"), pick("gateway"), pick("audit"), pick("gap")
    return {
        "scenario_count": len(results),
        "errors": [r["name"] for r in results if r["error"]],
        "benign": {"total": len(benign), "false_alarms": sum(r["detected"] for r in benign)},
        "gateway": {"total": len(gateway), "blocked_and_logged": sum(r["detected"] for r in gateway)},
        "audit": {
            "total": len(audit),
            **{
                layer: sum(bool(r["layers"][layer]) for r in audit if r["layers"])
                for layer in LAYERS
            },
        },
        "known_gaps": {"total": len(gaps), "undetected": sum(not r["detected"] for r in gaps)},
    }