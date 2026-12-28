from audit.receipts import audit_log as default_audit_log

# Events that belong to no workflow (sign-ins) go in one dedicated chain.
SYSTEM_AUTH_WORKFLOW = "system-auth"
SYSTEM_PREFIX = "system-"


def record_system_event(event_type: str, fields: dict, audit=None) -> dict:
    audit = audit if audit is not None else default_audit_log
    return audit.append(SYSTEM_AUTH_WORKFLOW, event_type, fields)