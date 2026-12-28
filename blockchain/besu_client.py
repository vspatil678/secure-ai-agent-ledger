import json
import threading
from pathlib import Path

from eth_account import Account
from web3 import Web3

from blockchain.anchor_client import AnchorError

ARTIFACT_PATH = Path(__file__).with_name("artifacts") / "AuditAnchor.json"
REQUEST_TIMEOUT_SECONDS = 30


def workflow_key(workflow_id: str) -> bytes:
    """On-chain key for a workflow: keccak256 of its ID string."""
    return bytes(Web3.keccak(text=workflow_id))


def _load_artifact() -> dict:
    if not ARTIFACT_PATH.exists():
        raise AnchorError("Contract artifact missing. Run: python -m blockchain.build")
    return json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))


def _connect(rpc_url: str) -> Web3:
    w3 = Web3(
        Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": REQUEST_TIMEOUT_SECONDS})
    )
    # QBFT is a proof-of-authority chain: block extraData holds validator data
    # and is longer than 32 bytes, so web3.py needs its PoA middleware.
    try:
        from web3.middleware import ExtraDataToPOAMiddleware  # web3 v7+

        w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    except ImportError:
        from web3.middleware import geth_poa_middleware  # web3 v6

        w3.middleware_onion.inject(geth_poa_middleware, layer=0)
    return w3


def _submit(w3: Web3, account, build_tx):
    """Build, sign locally, send and wait for a transaction. Raises on revert."""
    params = {
        "from": account.address,
        "nonce": w3.eth.get_transaction_count(account.address, "pending"),
        "chainId": w3.eth.chain_id,
        # The genesis file has no London fork, so blocks have no base fee.
        # Send legacy transactions instead of EIP-1559 ones.
        "gasPrice": w3.eth.gas_price,
    }
    signed = account.sign_transaction(build_tx(params))
    raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
    tx_hash = w3.eth.send_raw_transaction(raw)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=REQUEST_TIMEOUT_SECONDS)
    if receipt["status"] != 1:
        raise AnchorError("transaction failed")
    return receipt


def deploy_contract(rpc_url: str, private_key: str) -> str:
    artifact = _load_artifact()
    w3 = _connect(rpc_url)
    account = Account.from_key(private_key)
    contract = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    try:
        receipt = _submit(w3, account, lambda p: contract.constructor().build_transaction(p))
    except AnchorError:
        raise
    except Exception as exc:
        raise AnchorError(f"deployment failed: {exc}") from exc
    return receipt["contractAddress"]


class BesuReadOnlyAnchorClient:
    def __init__(self, rpc_url: str, contract_address: str):
        self._w3 = _connect(rpc_url)
        self._contract = self._w3.eth.contract(
            address=Web3.to_checksum_address(contract_address),
            abi=_load_artifact()["abi"],
        )

    def anchor_count(self, workflow_id: str) -> int:
        try:
            return int(self._contract.functions.anchorCount(workflow_key(workflow_id)).call())
        except Exception as exc:
            raise AnchorError(f"read failed: {exc}") from exc

    def get_anchor(self, workflow_id: str, batch_no: int) -> dict:
        try:
            root, head, first, last, at = self._contract.functions.getAnchor(
                workflow_key(workflow_id), batch_no
            ).call()
        except Exception as exc:
            raise AnchorError(f"read failed: {exc}") from exc
        return {
            "merkle_root": bytes(root).hex(),
            "last_event_hash": bytes(head).hex(),
            "first_seq": int(first),
            "last_seq": int(last),
            "anchored_at": int(at),
        }


class BesuAnchorClient(BesuReadOnlyAnchorClient):
    def __init__(self, rpc_url: str, private_key: str, contract_address: str):
        super().__init__(rpc_url, contract_address)
        self._account = Account.from_key(private_key)
        self._send_lock = threading.Lock()  # one in-flight transaction per account

    def anchor_batch(self, batch: dict) -> str:
        function = self._contract.functions.anchorBatch(
            workflow_key(batch["workflow_id"]),
            batch["batch_no"],
            bytes.fromhex(batch["merkle_root"]),
            bytes.fromhex(batch["previous_batch_root"]),
            bytes.fromhex(batch["last_event_hash"]),
            batch["first_seq"],
            batch["last_seq"],
        )
        try:
            with self._send_lock:
                receipt = _submit(
                    self._w3, self._account, lambda p: function.build_transaction(p)
                )
        except AnchorError:
            raise
        except Exception as exc:
            raise AnchorError(f"anchor rejected or failed: {exc}") from exc
        return receipt["transactionHash"].hex()