import argparse

from audit.receipts import audit_log, verify_chain
from backend.app.core.config import settings
from observation.client import CheckpointClient


def replay(workflow_id: str, *, apply: bool) -> int:
    receipts = audit_log.get_workflow(workflow_id)
    if not receipts:
        raise ValueError("No receipts found for this workflow")
    if any(receipt.get("checkpoint_version") != 1 for receipt in receipts):
        raise ValueError("Workflow contains receipts that were not configured for checkpoints")
    problems = [item for item in verify_chain(receipts) if item["code"] != "INTENT_WITHOUT_OUTCOME"]
    if problems:
        raise ValueError("Receipt chain failed integrity verification; do not replay it")
    if apply:
        witness = CheckpointClient(
            settings.CHECKPOINT_URL, settings.CHECKPOINT_WRITE_TOKEN, settings.CHECKPOINT_PUBLIC_KEY,
        )
        for receipt in receipts:
            witness.record(receipt)
    return len(receipts)


def main() -> None:
    parser = argparse.ArgumentParser(description="Review or replay a workflow's signed receipt checkpoints")
    parser.add_argument("--workflow", required=True, help="Workflow ID")
    parser.add_argument("--apply", action="store_true", help="Write checkpoints after reviewing the workflow")
    args = parser.parse_args()
    count = replay(args.workflow, apply=args.apply)
    print(f"{'Replayed' if args.apply else 'Ready to replay'} {count} signed receipt checkpoint(s).")


if __name__ == "__main__":
    main()
