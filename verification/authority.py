import base64
import binascii
from collections import defaultdict

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from authorization.crypto import canonical_bytes, record_hash
from authorization.policy import MAX_CHAIN_DEPTH, parse_expiry, validate_chain_policy


class AgentPublicKeys:
    def __init__(self, keys: dict[str, str]):
        self._keys: dict[str, Ed25519PublicKey] = {}
        for agent_id, encoded in keys.items():
            if not isinstance(agent_id, str) or not agent_id or not isinstance(encoded, str):
                raise ValueError("Invalid verifier agent public-key mapping")
            try:
                self._keys[agent_id] = Ed25519PublicKey.from_public_bytes(
                    base64.b64decode(encoded, validate=True)
                )
            except (ValueError, binascii.Error) as exc:
                raise ValueError("Invalid verifier agent public key") from exc

    def __bool__(self) -> bool:
        return bool(self._keys)

    def contains(self, agent_id: str) -> bool:
        return agent_id in self._keys

    def verify(self, delegation: dict) -> bool:
        signer = delegation.get("signer_id")
        signature = delegation.get("signature")
        if not isinstance(signer, str) or not isinstance(signature, str) or signer not in self._keys:
            return False
        try:
            self._keys[signer].verify(
                base64.b64decode(signature, validate=True),
                canonical_bytes({k: v for k, v in delegation.items() if k != "signature"}),
            )
            return True
        except (InvalidSignature, ValueError, TypeError, binascii.Error):
            return False


def _well_formed(delegation: dict) -> bool:
    required = (
        "delegation_id", "workflow_id", "parent_agent_id", "agent_id", "task",
        "timestamp_utc", "expires_at_utc", "parent_delegation_id", "signer_id", "signature",
    )
    return (
        all(isinstance(delegation.get(key), str) for key in required)
        and all(delegation.get(key) for key in (
            "delegation_id", "workflow_id", "agent_id", "signer_id", "signature"
        ))
        and isinstance(delegation.get("allowed_actions"), list)
        and all(isinstance(action, str) for action in delegation["allowed_actions"])
    )


def verify_authority(
    workflow_id: str, receipts: list[dict], keys: AgentPublicKeys, trusted_issuers: set[str],
) -> tuple[str, list[dict]]:
    if not keys:
        return "not_checked", []

    findings: list[dict] = []
    issuances: dict[str, list[dict]] = defaultdict(list)
    outcomes: dict[str, list[dict]] = defaultdict(list)
    grants: dict[str, list[dict]] = defaultdict(list)
    revocations: list[tuple[int, str]] = []
    partial = False
    checked = False

    def finding(code: str, receipt: dict) -> None:
        findings.append({"code": code, "sequence_no": receipt.get("sequence_no")})

    for receipt in receipts:
        event = receipt.get("event_type")
        seq = receipt.get("sequence_no")
        if event == "delegation_issued":
            did = receipt.get("delegation_id")
            if not isinstance(did, str) or not did or type(seq) is not int:
                finding("AUTHORITY_EVIDENCE_INVALID", receipt)
                continue
            issuances[did].append(receipt)
            delegation = receipt.get("delegation")
            if delegation is None and "delegation_evidence_version" not in receipt:
                partial = True
                continue
            checked = True
            if not isinstance(delegation, dict) or not _well_formed(delegation):
                finding("AUTHORITY_EVIDENCE_MISSING", receipt)
                continue
            if (
                receipt.get("delegation_evidence_version") != 1
                or record_hash(delegation) != receipt.get("delegation_hash")
                or delegation.get("workflow_id") != workflow_id
                or any(delegation.get(k) != receipt.get(v) for k, v in (
                    ("delegation_id", "delegation_id"), ("signer_id", "issuer_id"),
                    ("agent_id", "agent_id"), ("parent_delegation_id", "parent_delegation_id"),
                    ("allowed_actions", "allowed_actions"), ("expires_at_utc", "expires_at_utc"),
                ))
            ):
                finding("AUTHORITY_EVIDENCE_MISMATCH", receipt)
                continue
            signer = delegation["signer_id"]
            if not keys.contains(signer):
                partial = True
                finding("AUTHORITY_KEY_UNAVAILABLE", receipt)
            elif not keys.verify(delegation):
                finding("AUTHORITY_INVALID_SIGNATURE", receipt)
        elif event == "outcome" and isinstance(receipt.get("intent_event_id"), str):
            outcomes[receipt["intent_event_id"]].append(receipt)
        elif event == "authorization_granted" and isinstance(receipt.get("intent_event_id"), str):
            grants[receipt["intent_event_id"]].append(receipt)
        elif event == "delegation_revoked":
            if type(seq) is int and isinstance(receipt.get("delegation_id"), str):
                revocations.append((seq, receipt["delegation_id"]))

    for intent in receipts:
        if intent.get("event_type") != "intent":
            continue
        related = outcomes.get(intent.get("event_id"), [])
        if not related:
            partial = True
            continue
        if len(related) != 1:
            finding("AUTHORITY_OUTCOME_AMBIGUOUS", intent)
            continue
        outcome = related[0]
        status = outcome.get("status")
        if status == "denied":
            continue
        if status not in {"executed", "error"}:
            finding("AUTHORITY_OUTCOME_INVALID", intent)
            continue
        if (
            status == "error" and not outcome.get("observation")
            and outcome.get("reason_code") != "OBSERVER_OUTCOME_UNKNOWN"
        ):
            continue
        checked = True
        ids, hashes, seq = (
            intent.get("delegation_chain_ids"), intent.get("delegation_chain_hashes"),
            intent.get("sequence_no"),
        )
        if (
            not isinstance(ids, list) or not isinstance(hashes, list)
            or not 1 <= len(ids) <= MAX_CHAIN_DEPTH or len(ids) != len(hashes)
            or any(not isinstance(item, str) or not item for item in ids + hashes)
            or len(set(ids)) != len(ids) or type(seq) is not int
            or not isinstance(intent.get("agent_id"), str)
            or not isinstance(intent.get("action"), str)
        ):
            finding("AUTHORITY_CHAIN_INVALID", intent)
            continue
        chain = []
        incomplete = False
        for did, digest in zip(ids, hashes):
            matches = issuances.get(did, [])
            if len(matches) != 1 or matches[0].get("sequence_no", seq) >= seq:
                finding("AUTHORITY_ISSUANCE_INVALID", intent)
                incomplete = True
                break
            issued = matches[0]
            delegation = issued.get("delegation")
            if delegation is None and "delegation_evidence_version" not in issued:
                partial = True
                incomplete = True
                break
            if (
                not isinstance(delegation, dict) or not _well_formed(delegation)
                or record_hash(delegation) != digest
                or issued.get("delegation_hash") != digest
            ):
                finding("AUTHORITY_EVIDENCE_MISMATCH", intent)
                incomplete = True
                break
            if not keys.contains(delegation["signer_id"]):
                partial = True
                incomplete = True
                break
            chain.append(delegation)
        if incomplete:
            continue
        decisions = grants.get(intent.get("event_id"), [])
        if len(decisions) != 1:
            finding("AUTHORITY_DECISION_MISSING", intent)
            continue
        decision = decisions[0]
        decision_seq, outcome_seq = decision.get("sequence_no"), outcome.get("sequence_no")
        if (
            type(decision_seq) is not int or type(outcome_seq) is not int
            or not seq < decision_seq < outcome_seq
            or decision.get("agent_id") != intent["agent_id"]
            or decision.get("action") != intent["action"]
        ):
            finding("AUTHORITY_DECISION_INVALID", intent)
            continue
        at = parse_expiry(decision.get("timestamp_utc"))
        if at is None:
            finding("AUTHORITY_TIMESTAMP_INVALID", intent)
            continue
        issued_at = [parse_expiry(link.get("timestamp_utc")) for link in chain]
        if any(value is None or value > at for value in issued_at):
            finding("AUTHORITY_TIMESTAMP_INVALID", intent)
            continue
        revoked = {did for rev_seq, did in revocations if rev_seq < decision_seq}
        denial = validate_chain_policy(
            chain, request_agent_id=intent["agent_id"], request_workflow_id=workflow_id,
            trusted_issuers=trusted_issuers, verify_signature=keys.verify,
            is_revoked=lambda did: did in revoked, now=at,
        )
        if denial:
            finding(f"AUTHORITY_{denial}", intent)
        elif intent["action"] not in chain[-1]["allowed_actions"]:
            finding("AUTHORITY_ACTION_NOT_ALLOWED", intent)

    return ("partial" if partial else "checked" if checked else "not_applicable"), findings
