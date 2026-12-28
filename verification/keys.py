import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class PublicKeyVerifier:
    def __init__(self, public_key_b64: str):
        try:
            raw = base64.b64decode(public_key_b64, validate=True)
            self._key = Ed25519PublicKey.from_public_bytes(raw)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("Gateway public key must be a base64 Ed25519 public key") from exc

    def verify(self, agent_id: str, message: bytes, signature_b64: str) -> bool:
        if agent_id != "gateway":
            return False
        try:
            self._key.verify(base64.b64decode(signature_b64, validate=True), message)
            return True
        except (InvalidSignature, ValueError, TypeError, binascii.Error):
            return False
