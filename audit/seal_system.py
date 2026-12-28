from audit.batches import batch_store
from audit.system import SYSTEM_AUTH_WORKFLOW


def main() -> None:
    batch = batch_store.seal(SYSTEM_AUTH_WORKFLOW)
    if batch is None:
        print("No system authentication receipts to seal.")
    else:
        print(f"Sealed system authentication batch {batch['batch_no']}.")


if __name__ == "__main__":
    main()