from backend.app.core.config import settings
from blockchain.besu_client import deploy_contract


def main() -> None:
    if not settings.ANCHOR_PRIVATE_KEY:
        raise SystemExit("ANCHOR_PRIVATE_KEY must be set in .env")
    address = deploy_contract(settings.BESU_RPC_URL, settings.ANCHOR_PRIVATE_KEY)
    print(f"AuditAnchor deployed at: {address}")
    print("Put this in .env as ANCHOR_CONTRACT_ADDRESS")


if __name__ == "__main__":
    main()