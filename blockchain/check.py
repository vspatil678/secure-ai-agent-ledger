from eth_account import Account
from web3 import Web3
from blockchain.besu_client import _connect
from backend.app.core.config import settings


def main() -> None:
    w3 = _connect(settings.BESU_RPC_URL)
    if not w3.is_connected():
        raise SystemExit(f"Cannot reach Besu at {settings.BESU_RPC_URL}")
    print("Connected. Chain ID:", w3.eth.chain_id, "| Block:", w3.eth.block_number)

    if not settings.ANCHOR_PRIVATE_KEY:
        raise SystemExit("ANCHOR_PRIVATE_KEY is not set")
    account = Account.from_key(settings.ANCHOR_PRIVATE_KEY)
    balance = w3.eth.get_balance(account.address)
    print("Anchor account:", account.address, "| Balance (wei):", balance)
    if balance == 0:
        print("WARNING: account is not funded; deployment may fail.")

    if settings.ANCHOR_CONTRACT_ADDRESS:
        code = w3.eth.get_code(Web3.to_checksum_address(settings.ANCHOR_CONTRACT_ADDRESS))
        print("Contract deployed:", len(code) > 0)
    else:
        print("ANCHOR_CONTRACT_ADDRESS not set yet.")


if __name__ == "__main__":
    main()