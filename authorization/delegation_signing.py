from authorization.crypto import canonical_bytes
from authorization.identity import key_registry


def _signing_body(record: dict) -> bytes:
    return canonical_bytes({k: v for k, v in record.items() if k != "signature"})


def sign_delegation(record: dict, signer_id: str) -> dict:
    signed = {**record, "signer_id": signer_id, "signature": ""}
    signed["signature"] = key_registry.sign(signer_id, _signing_body(signed))
    return signed


def verify_delegation(record: dict) -> bool:
    signer_id = record.get("signer_id", "")
    signature = record.get("signature", "")
    if not signer_id or not signature:
        return False
    return key_registry.verify(signer_id, _signing_body(record), signature)