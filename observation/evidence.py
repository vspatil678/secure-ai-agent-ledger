import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from authorization.crypto import canonical_bytes


class ObservationVerifier:
    def __init__(self, public_key_b64: str):
        try:
            self._key = Ed25519PublicKey.from_public_bytes(
                base64.b64decode(public_key_b64, validate=True)
            )
        except (ValueError, binascii.Error) as exc:
            raise ValueError("Invalid observer public key") from exc

    def verify(self, record: dict) -> bool:
        if not isinstance(record, dict) or record.get("signer_id") != "tool-observer":
            return False
        try:
            signature = base64.b64decode(record["signature"], validate=True)
            self._key.verify(
                signature,
                canonical_bytes({k: v for k, v in record.items() if k != "signature"}),
            )
            return True
        except (InvalidSignature, KeyError, TypeError, ValueError, binascii.Error):
            return False


def reconcile_observations(
    workflow_id: str, receipts: list[dict], observations: list[dict],
    verifier: ObservationVerifier,
) -> list[dict]:
    findings: list[dict] = []
    intents = {
        r.get("event_id"): r for r in receipts if r.get("event_type") == "intent"
    }
    outcomes = {
        r.get("intent_event_id"): r for r in receipts if r.get("event_type") == "outcome"
    }
    seen: set[str] = set()
    common = ("workflow_id", "request_id", "intent_event_id", "agent_id", "action", "request_hash")
    for pair in observations:
        if not isinstance(pair, dict) or not verifier.verify(pair.get("started")):
            findings.append({"code": "OBSERVER_SIGNATURE_INVALID"})
            continue
        started = pair["started"]
        intent_id = started.get("intent_event_id")
        if not isinstance(intent_id, str) or not intent_id or started.get("workflow_id") != workflow_id:
            findings.append({"code": "OBSERVER_EVIDENCE_INVALID"})
            continue
        if intent_id in seen:
            findings.append({"code": "DUPLICATE_OBSERVATION", "intent_event_id": intent_id})
            continue
        seen.add(intent_id)
        if started.get("phase") != "started":
            findings.append({"code": "OBSERVER_EVIDENCE_INVALID", "intent_event_id": intent_id})
            continue
        intent = intents.get(intent_id)
        if intent is None:
            findings.append({"code": "UNRECORDED_TOOL_EXECUTION", "intent_event_id": intent_id})
        elif any(started.get(k) != intent.get(k) for k in (
            "workflow_id", "request_id", "agent_id", "action", "request_hash",
        )):
            findings.append({"code": "OBSERVER_INTENT_MISMATCH", "intent_event_id": intent_id})
        finished = pair.get("finished")
        if finished is None:
            findings.append({"code": "OBSERVER_EXECUTION_UNFINISHED", "intent_event_id": intent_id})
            continue
        if not verifier.verify(finished):
            findings.append({"code": "OBSERVER_SIGNATURE_INVALID", "intent_event_id": intent_id})
            continue
        if finished.get("phase") != "finished" or any(
            finished.get(k) != started.get(k) for k in common
        ):
            findings.append({"code": "OBSERVER_EVIDENCE_INVALID", "intent_event_id": intent_id})
            continue
        outcome = outcomes.get(intent_id)
        if outcome is None:
            findings.append({"code": "OBSERVER_OUTCOME_MISSING", "intent_event_id": intent_id})
        elif (
            outcome.get("status") != finished.get("status")
            or outcome.get("reason_code") != finished.get("reason_code")
            or outcome.get("result_hash") != finished.get("result_hash")
        ):
            findings.append({"code": "OBSERVER_OUTCOME_MISMATCH", "intent_event_id": intent_id})

    for intent_id, outcome in outcomes.items():
        if outcome.get("status") == "executed" and intent_id not in seen:
            findings.append({"code": "OBSERVER_EVIDENCE_MISSING", "intent_event_id": intent_id})
    return findings
