import argparse
import base64
import getpass
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def create_key(path: Path, password: str) -> str:
    if len(password) < 12:
        raise ValueError("The passphrase must contain at least 12 characters")
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode("utf-8")),
    )
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as target:
        target.write(private)
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(public).decode("ascii")


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a new encrypted observer signing key")
    parser.add_argument("--key", required=True, type=Path, help="New key path; existing files are never replaced")
    args = parser.parse_args()
    password = getpass.getpass("Observer key passphrase: ")
    if password != getpass.getpass("Confirm passphrase: "):
        raise ValueError("Passphrases do not match")
    print(create_key(args.key, password))


if __name__ == "__main__":
    main()
