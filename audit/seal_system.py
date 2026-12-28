from audit.batches import batch_store
from audit.system import SYSTEM_AUTH_WORKFLOW
from blockchain.anchor_client import get_anchor_client
from blockchain.anchoring import anchor_workflow_safely


def main() -> None:
    """Seal and anchor new sign-in receipts. Safe to run repeatedly or on a schedule."""
    batch = batch_store.seal(SYSTEM_AUTH_WORKFLOW)
    result = anchor_workflow_safely(
        get_anchor_client(), SYSTEM_AUTH_WORKFLOW, batch_store.get_batches(SYSTEM_AUTH_WORKFLOW)
    )
    sealed = (
        "nothing new to seal"
        if batch is None
        else f"sealed receipts #{batch['first_seq']} to #{batch['last_seq']}"
    )
    print(f"{sealed}; anchoring: {result['status']}")


if __name__ == "__main__":
    main()