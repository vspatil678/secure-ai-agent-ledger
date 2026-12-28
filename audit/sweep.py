import argparse
import time
from datetime import datetime, timedelta, timezone

from audit.batches import batch_store as default_batches
from audit.receipts import audit_log as default_audit
from blockchain.anchor_client import get_anchor_client
from blockchain.anchoring import anchor_workflow_safely

DEFAULT_IDLE_SECONDS = 300
DEFAULT_LOOKBACK_HOURS = 168
MIN_INTERVAL_SECONDS = 30


def sweep(
    *,
    audit=None,
    batches=None,
    anchor_client=None,
    idle_seconds: int = DEFAULT_IDLE_SECONDS,
    lookback_hours: int = DEFAULT_LOOKBACK_HOURS,
    now: datetime | None = None,
) -> dict:
    """Seal and anchor idle workflows. Safe to run repeatedly and concurrently.
    Returns counts only."""
    audit = audit if audit is not None else default_audit
    batches = batches if batches is not None else default_batches
    now = now or datetime.now(timezone.utc)

    activity = audit.workflow_activity(now - timedelta(hours=lookback_hours))
    idle_cutoff = now - timedelta(seconds=idle_seconds)
    candidates = [wf for wf, last in sorted(activity, key=lambda item: item[1]) if last <= idle_cutoff]

    summary = {"examined": len(candidates), "sealed": 0, "anchored_batches": 0, "pending": 0, "errors": 0}
    for workflow_id in candidates:
        try:
            if batches.seal(workflow_id) is not None:
                summary["sealed"] += 1
            existing = batches.get_batches(workflow_id)
            if existing and anchor_client is not None:
                result = anchor_workflow_safely(anchor_client, workflow_id, existing)
                summary["anchored_batches"] += len(result["tx_hashes"])
                if result["status"] == "pending":
                    summary["pending"] += 1
        except Exception:
            summary["errors"] += 1  # never print the exception: it could carry data
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Seal and anchor idle workflows")
    parser.add_argument("--idle-seconds", type=int, default=DEFAULT_IDLE_SECONDS)
    parser.add_argument("--lookback-hours", type=int, default=DEFAULT_LOOKBACK_HOURS)
    parser.add_argument("--loop", action="store_true", help="keep running")
    parser.add_argument("--interval", type=int, default=300, help="seconds between sweeps with --loop")
    args = parser.parse_args()
    if args.idle_seconds < 0 or args.lookback_hours < 1 or args.interval < MIN_INTERVAL_SECONDS:
        raise SystemExit(f"idle-seconds >= 0, lookback-hours >= 1, interval >= {MIN_INTERVAL_SECONDS}")

    while True:
        try:
            s = sweep(
                anchor_client=get_anchor_client(),
                idle_seconds=args.idle_seconds,
                lookback_hours=args.lookback_hours,
            )
            print(
                f"examined={s['examined']} sealed={s['sealed']} anchored_batches={s['anchored_batches']} "
                f"pending={s['pending']} errors={s['errors']}",
                flush=True,
            )
        except Exception as exc:
            print(f"sweep failed: {type(exc).__name__}", flush=True)
            if not args.loop:
                raise SystemExit(1) from None
        if not args.loop:
            return
        time.sleep(args.interval)


if __name__ == "__main__":
    main()