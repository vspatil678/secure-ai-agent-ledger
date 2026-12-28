import argparse
import base64
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main() -> None:
    parser = argparse.ArgumentParser(description="Export the gateway's Ed25519 public key")
    parser.add_argument("--key", required=True, type=Path, help="Existing gateway private-key file")
    args = parser.parse_args()
    password = os.getenv("VERIFIER_EXPORT_KEY_PASSPHRASE")
    key = serialization.load_pem_private_key(
        args.key.read_bytes(), password=password.encode("utf-8") if password else None
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Gateway key must be an Ed25519 private key")
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    print(base64.b64encode(public).decode("ascii"))


if __name__ == "__main__":
    main()
