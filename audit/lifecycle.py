from datetime import datetime, timezone

LIFECYCLE_VERSION = 1
DEFAULT_MAX_AGE_SECONDS = 30 * 60  # a started workflow older than this with no finish is flagged
ALLOWED_AFTER_FINISH = {"delegation_revoked"}


def _parse_time(raw) -> datetime | None:
    if not isinstance(raw, str):
        return None
    try:
        value = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return value if value.tzinfo is not None else None


def _seq(receipt: dict):
    value = receipt.get("sequence_no")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _of_type(receipts: list[dict], event_type: str) -> list[dict]:
    return [r for r in receipts if isinstance(r, dict) and r.get("event_type") == event_type]


def lifecycle_summary(receipts: list[dict], now=None, max_age_seconds=DEFAULT_MAX_AGE_SECONDS) -> dict:
    """state: not_tracked | in_progress | finished | unfinished."""
    now = now or datetime.now(timezone.utc)
    started = _of_type(receipts, "workflow_started")
    if not started or not started[0].get("lifecycle_version"):
        return {"state": "not_tracked", "status": ""}

    finished = _of_type(receipts, "workflow_finished")
    if finished:
        return {"state": "finished", "status": str(finished[0].get("status", ""))}

    began = _parse_time(started[0].get("timestamp_utc"))
    if began is None or (now - began).total_seconds() > max_age_seconds:
        return {"state": "unfinished", "status": ""}
    return {"state": "in_progress", "status": ""}


def verify_lifecycle(receipts: list[dict], now=None, max_age_seconds=DEFAULT_MAX_AGE_SECONDS) -> list[dict]:
    summary = lifecycle_summary(receipts, now, max_age_seconds)
    if summary["state"] == "not_tracked":
        return []

    findings: list[dict] = []
    started = _of_type(receipts, "workflow_started")
    finished = _of_type(receipts, "workflow_finished")

    if len(started) > 1:
        findings.append({"code": "DUPLICATE_WORKFLOW_START"})
    if len(finished) > 1:
        findings.append({"code": "DUPLICATE_WORKFLOW_FINISH"})

    if _parse_time(started[0].get("timestamp_utc")) is None:
        findings.append({"code": "START_TIMESTAMP_INVALID"})
    elif summary["state"] == "unfinished":
        findings.append({"code": "WORKFLOW_UNFINISHED"})

    if finished and _seq(finished[0]) is not None:
        finish_seq = _seq(finished[0])
        for r in receipts:
            seq = _seq(r) if isinstance(r, dict) else None
            if seq is not None and seq > finish_seq and r.get("event_type") not in ALLOWED_AFTER_FINISH:
                findings.append({"code": "RECEIPTS_AFTER_FINISH", "sequence_no": seq})
                break

    return findings