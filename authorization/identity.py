import base64
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.app.core.config import PROJECT_ROOT, settings

_AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class AgentKeyRegistry:
    """Ed25519 key store, one key pair per agent.

    With key_dir=None keys live in memory only. With a key_dir, each key is
    saved as <agent_id>.key (PKCS8 PEM, encrypted if a passphrase is set) and
    all existing keys are loaded at startup, so old signatures stay verifiable.
    """

    def __init__(self, key_dir: Path | None = None, passphrase: str = ""):
        self._private_keys: dict[str, Ed25519PrivateKey] = {}
        self._key_dir = key_dir
        self._password = passphrase.encode("utf-8") if passphrase else None

        if key_dir is not None:
            key_dir.mkdir(parents=True, exist_ok=True)
            for path in sorted(key_dir.glob("*.key")):
                if _AGENT_ID_RE.match(path.stem):
                    self._private_keys[path.stem] = self._load(path)

    def _load(self, path: Path) -> Ed25519PrivateKey:
        key = serialization.load_pem_private_key(path.read_bytes(), password=self._password)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path.name} is not an Ed25519 key")
        return key

    def _persist(self, agent_id: str, key: Ed25519PrivateKey) -> Ed25519PrivateKey:
        path = self._key_dir / f"{agent_id}.key"
        encryption = (
            serialization.BestAvailableEncryption(self._password)
            if self._password
            else serialization.NoEncryption()
        )
        pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
        )
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            return self._load(path)  # another process created it first
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem)
        return key

    def register(self, agent_id: str) -> None:
        if agent_id in self._private_keys:
            return
        if self._key_dir is None:
            self._private_keys[agent_id] = Ed25519PrivateKey.generate()
            return
        if not _AGENT_ID_RE.match(agent_id):
            raise ValueError("invalid agent_id for key storage")
        self._private_keys[agent_id] = self._persist(agent_id, Ed25519PrivateKey.generate())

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


def _build_registry() -> AgentKeyRegistry:
    if not settings.KEY_STORE_DIR:
        return AgentKeyRegistry()
    key_dir = Path(settings.KEY_STORE_DIR)
    if not key_dir.is_absolute():
        key_dir = PROJECT_ROOT / key_dir
    return AgentKeyRegistry(key_dir=key_dir, passphrase=settings.KEY_PASSPHRASE)


key_registry = _build_registry()