import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class AgentKeyRegistry:
    """Development-only, in-memory Ed25519 key store (one key pair per agent)."""

    def __init__(self):
        self._private_keys: dict[str, Ed25519PrivateKey] = {}

    def register(self, agent_id: str) -> None:
        if agent_id not in self._private_keys:
            self._private_keys[agent_id] = Ed25519PrivateKey.generate()

    def public_key_b64(self, agent_id: str) -> str:
        raw = self._private_keys[agent_id].public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw).decode()

    def sign(self, agent_id: str, message: bytes) -> str:
        signature = self._private_keys[agent_id].sign(message)
        return base64.b64encode(signature).decode()

    def verify(self, agent_id: str, message: bytes, signature_b64: str) -> bool:
        if agent_id not in self._private_keys:
            return False
        try:
            self._private_keys[agent_id].public_key().verify(
                base64.b64decode(signature_b64), message
            )
            return True
        except (InvalidSignature, ValueError):
            return False


key_registry = AgentKeyRegistry()