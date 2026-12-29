import hmac
import json
import os
from datetime import datetime

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from audit.coverage import verify_delegation_coverage
from audit.anchor_verify import unanchored_batches, verify_anchors
from audit.lifecycle import verify_lifecycle
from audit.memory import verify_memory_guard, verify_persistent_memory
from audit.verification import verify_batch, verify_batch_sequence, verify_chain
from observation.client import ObserverError, ObserverEvidenceClient
from observation.evidence import reconcile_observations
from observation.checkpoints import reconcile_checkpoints
from verification.authority import AgentPublicKeys, verify_authority
from verification.keys import PublicKeyVerifier

MAX_RECORDS = 5000


class EvidenceBundle(BaseModel):
    workflow_id: str = Field(min_length=1, max_length=200)
    receipts: list[dict] = Field(max_length=MAX_RECORDS)
    batches: list[dict] = Field(default_factory=list, max_length=MAX_RECORDS)


def create_app(
    public_key_b64: str | None = None, api_token: str | None = None,
    observer: ObserverEvidenceClient | None = None,
    anchor_client=None,
    agent_public_keys: dict[str, str] | None = None,
    require_checkpoints: bool | None = None,
) -> FastAPI:
    key = public_key_b64 if public_key_b64 is not None else os.getenv("VERIFIER_GATEWAY_PUBLIC_KEY", "")
    token = api_token if api_token is not None else os.getenv("VERIFIER_API_TOKEN", "")
    if len(token) < 32 or not token.isascii():
        raise ValueError("VERIFIER_API_TOKEN must contain at least 32 ASCII characters")
    verifier = PublicKeyVerifier(key)
    if require_checkpoints is None:
        raw_required = os.getenv("VERIFIER_REQUIRE_CHECKPOINTS", "false").lower()
        if raw_required not in {"true", "false"}:
            raise ValueError("VERIFIER_REQUIRE_CHECKPOINTS must be true or false")
        require_checkpoints = raw_required == "true"
    if agent_public_keys is None:
        raw_agent_keys = os.getenv("VERIFIER_AGENT_PUBLIC_KEYS", "")
        try:
            agent_public_keys = json.loads(raw_agent_keys) if raw_agent_keys else {}
        except json.JSONDecodeError as exc:
            raise ValueError("VERIFIER_AGENT_PUBLIC_KEYS must be a JSON object") from exc
    if not isinstance(agent_public_keys, dict):
        raise ValueError("VERIFIER_AGENT_PUBLIC_KEYS must be a JSON object")
    agent_keys = AgentPublicKeys(agent_public_keys)
    if agent_keys and not agent_keys.contains("root-agent"):
        raise ValueError("The root-agent public key must be pinned for authority verification")
    if observer is None:
        observer_url = os.getenv("VERIFIER_OBSERVER_URL", "")
        observer_token = os.getenv("VERIFIER_OBSERVER_READ_TOKEN", "")
        observer_key = os.getenv("VERIFIER_OBSERVER_PUBLIC_KEY", "")
        if any((observer_url, observer_token, observer_key)):
            try:
                observer = ObserverEvidenceClient(observer_url, observer_token, observer_key)
            except ObserverError as exc:
                raise ValueError("Invalid verifier observer configuration") from exc
    if require_checkpoints and observer is None:
        raise ValueError("Checkpoint verification requires an observer")
    if anchor_client is None:
        rpc_url = os.getenv("VERIFIER_BESU_RPC_URL", "")
        contract = os.getenv("VERIFIER_ANCHOR_CONTRACT_ADDRESS", "")
        if bool(rpc_url) != bool(contract):
            raise ValueError("Both verifier Besu RPC URL and contract address are required")
        if rpc_url and contract:
            from blockchain.besu_client import BesuReadOnlyAnchorClient
            anchor_client = BesuReadOnlyAnchorClient(rpc_url, contract)
    app = FastAPI(title="Independent Evidence Verifier", docs_url=None, redoc_url=None, openapi_url=None)

    def require_token(authorization: str = Header(default="")) -> None:
        if not hmac.compare_digest(authorization.encode("utf-8"), f"Bearer {token}".encode("ascii")):
            raise HTTPException(status_code=401, detail="Invalid verifier credentials")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/capabilities", dependencies=[Depends(require_token)])
    def capabilities():
        return {
            "observation": observer is not None,
            "checkpoints": require_checkpoints and observer is not None,
            "authority": agent_keys.contains("root-agent"),
            "anchors": anchor_client is not None,
        }

    @app.post("/verify", dependencies=[Depends(require_token)])
    def verify(bundle: EvidenceBundle):
        receipts, batches = bundle.receipts, bundle.batches
        if any(r.get("workflow_id") != bundle.workflow_id for r in receipts):
            raise HTTPException(status_code=422, detail="Receipt workflow mismatch")
        if any(b.get("workflow_id") != bundle.workflow_id for b in batches):
            raise HTTPException(status_code=422, detail="Batch workflow mismatch")
        for batch in batches:
            first, last = batch.get("first_seq"), batch.get("last_seq")
            if (
                type(first) is not int or type(last) is not int
                or first < 1 or last < first or last > MAX_RECORDS
            ):
                raise HTTPException(status_code=422, detail="Invalid batch range")
        try:
            findings = [{"code": "RECEIPTS_MISSING"}] if not receipts else []
            findings += verify_chain(receipts, verifier)
            findings += verify_delegation_coverage(receipts)
            findings += verify_lifecycle(receipts)
            findings += verify_memory_guard(receipts)
            findings += verify_persistent_memory(receipts, verifier)
            authority_status, authority_findings = verify_authority(
                bundle.workflow_id, receipts, agent_keys, {"root-agent"}
            )
            findings += authority_findings
            findings += verify_batch_sequence(batches)
            for batch in batches:
                findings += verify_batch(batch, receipts, verifier)
        except (KeyError, TypeError, ValueError, OverflowError):
            raise HTTPException(status_code=422, detail="Malformed evidence bundle") from None
        observation_status = "not_checked"
        observed_operations = None
        if observer is not None:
            try:
                observations = observer.get_workflow(bundle.workflow_id)
            except ObserverError:
                raise HTTPException(status_code=503, detail="Independent observer unavailable") from None
            findings += reconcile_observations(
                bundle.workflow_id, receipts, observations, observer.verifier
            )
            observation_status = "checked"
            observed_operations = len(observations)
        checkpoint_status = "not_checked"
        checkpoint_count = None
        if require_checkpoints and observer is not None:
            try:
                checkpoints = observer.get_checkpoints(bundle.workflow_id)
            except ObserverError:
                raise HTTPException(status_code=503, detail="Independent checkpoints unavailable") from None
            findings += reconcile_checkpoints(bundle.workflow_id, receipts, checkpoints, observer.verifier)
            memory_checkpoints: dict[str, list[dict]] = {}
            for receipt in receipts:
                if receipt.get("event_type") != "persistent_memory_consumed":
                    continue
                history = receipt.get("memory_history")
                if not isinstance(history, list) or len(history) != 2 or not all(
                    isinstance(record, dict) for record in history
                ):
                    continue
                memory_workflow = f"system-memory-{receipt.get('memory_id')}"
                try:
                    if memory_workflow not in memory_checkpoints:
                        memory_checkpoints[memory_workflow] = observer.get_checkpoints(memory_workflow)
                    consumed_at = datetime.fromisoformat(receipt["timestamp_utc"])
                    witnessed_before_use = [
                        checkpoint for checkpoint in memory_checkpoints[memory_workflow]
                        if datetime.fromisoformat(checkpoint["timestamp_utc"]) <= consumed_at
                    ]
                except ObserverError:
                    raise HTTPException(status_code=503, detail="Independent memory checkpoints unavailable") from None
                except (KeyError, TypeError, ValueError):
                    raise HTTPException(status_code=422, detail="Malformed memory checkpoint evidence") from None
                findings += reconcile_checkpoints(
                    memory_workflow, history, witnessed_before_use, observer.verifier,
                )
                if any(record.get("checkpoint_version") != 1 for record in history):
                    findings.append({"code": "PERSISTENT_MEMORY_CHECKPOINTS_INCOMPLETE"})
            checkpoint_count = len(checkpoints)
            checkpoint_status = (
                "partial" if any(r.get("checkpoint_version") != 1 for r in receipts)
                else "checked" if receipts or checkpoints else "not_applicable"
            )
        anchor_status = "not_checked"
        anchors = []
        if anchor_client is not None:
            from blockchain.anchor_client import AnchorError
            try:
                count = anchor_client.anchor_count(bundle.workflow_id)
                if count < 0 or count > MAX_RECORDS:
                    raise AnchorError("Anchor count exceeds verifier limit")
                anchors = [
                    {**anchor_client.get_anchor(bundle.workflow_id, n), "batch_no": n}
                    for n in range(1, count + 1)
                ]
                if any(
                    type(a.get("first_seq")) is not int
                    or type(a.get("last_seq")) is not int
                    or a["first_seq"] < 1 or a["last_seq"] < a["first_seq"]
                    or a["last_seq"] > MAX_RECORDS
                    for a in anchors
                ):
                    raise AnchorError("Invalid anchor range")
                findings += verify_anchors(receipts, batches, anchors)
            except AnchorError:
                raise HTTPException(status_code=503, detail="Independent anchor check unavailable") from None
            anchor_status = "checked"
        sealed_through = max((b["last_seq"] for b in batches), default=0)
        return {
            "workflow_id": bundle.workflow_id,
            "receipt_count": len(receipts),
            "batch_count": len(batches),
            "no_findings": not findings,
            "findings": findings,
            "claimed_sealed_through": sealed_through,
            "unsealed_receipts": sum(
                1 for receipt in receipts
                if isinstance(receipt.get("sequence_no"), int)
                and receipt["sequence_no"] > sealed_through
            ),
            "anchor_status": anchor_status,
            "anchored_batches": len(anchors),
            "unanchored_batches": unanchored_batches(batches, anchors) if anchor_status == "checked" else [],
            "independent_tool_observation": observation_status,
            "observed_operations": observed_operations,
            "checkpoint_status": checkpoint_status,
            "checkpoint_count": checkpoint_count,
            "independent_authority": authority_status,
        }

    return app
