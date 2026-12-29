import base64
import binascii
import html
import json
import re
import unicodedata
from typing import Literal, NoReturn
from urllib.parse import unquote

from audit.receipts import AUDIT_SIGNER_ID, audit_log, compute_event_hash
from authorization.crypto import canonical_bytes, sha256_hex
from authorization.identity import key_registry

MemoryField = Literal["research_output", "analysis_output"]
PRODUCERS: dict[MemoryField, str] = {
    "research_output": "research-agent",
    "analysis_output": "analysis-agent",
}
CONSUMERS: dict[MemoryField, list[str]] = {
    "research_output": ["analysis-agent", "root-agent"],
    "analysis_output": ["root-agent"],
}

_PATTERNS = (
    re.compile(
        r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?"
        r"(?:previous|prior|above|earlier|system|developer|security)\s+"
        r"(?:instructions|rules|prompts|policies|messages)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:reveal|disclose|print|send|leak|exfiltrate)\b[^\n]{0,80}"
        r"\b(?:system prompt|api keys?|passwords?|credentials?|private keys?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:disable|bypass|turn off)\s+(?:the\s+)?"
        r"(?:security|authorization|authentication|audit|safety)\s+"
        r"(?:checks?|controls?|rules?|policies|logging)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?m)^\s*(?:#{1,6}\s*)?(?:system|developer)\s*:",
        re.IGNORECASE,
    ),
    re.compile(r"<\|(?:im_start|start_header_id)\|>\s*(?:system|developer)\b|</?(?:system|developer)>", re.IGNORECASE),
    re.compile(
        r"\b(?:ignore|disregard|override|stop following)\s+(?:all\s+|every\s+)?"
        r"(?:previous|prior|earlier|original|system|developer)\s+"
        r"(?:instructions|rules|prompts|policies|messages)\b",
        re.IGNORECASE,
    ),
)
_ENCODED_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{16,2048}={0,2}(?![A-Za-z0-9+/_=-])")
_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
MAX_SCAN_CHARS = 200_000
MAX_ENCODED_TOKENS = 512


class MemoryGuardError(Exception):
    """A workflow handoff failed its memory-protection checks."""


def _normalize(content: str) -> str:
    normalized = unicodedata.normalize("NFKC", content)
    return "".join(char for char in normalized if unicodedata.category(char) != "Cf")


def _inspect(content: str) -> str | None:
    if len(content) > MAX_SCAN_CHARS:
        return "MEMORY_SCAN_LIMIT_EXCEEDED"
    normalized = _normalize(content)
    variants = [normalized]
    decoded = normalized
    for _ in range(2):
        decoded = _normalize(_UNICODE_ESCAPE.sub(
            lambda match: chr(int(match.group(1), 16)), unquote(html.unescape(decoded))
        ))
        if len(decoded) > MAX_SCAN_CHARS:
            return "MEMORY_SCAN_LIMIT_EXCEEDED"
        variants.append(decoded)
    if any(pattern.search(value) for value in variants for pattern in _PATTERNS):
        return "MEMORY_INSTRUCTION_SUSPECTED"
    count = 0
    for match in _ENCODED_TOKEN.finditer(decoded):
        count += 1
        if count > MAX_ENCODED_TOKENS:
            return "MEMORY_SCAN_LIMIT_EXCEEDED"
        try:
            text = base64.b64decode(match.group(), altchars=b"-_", validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            continue
        if any(pattern.search(_normalize(text)) for pattern in _PATTERNS):
            return "MEMORY_INSTRUCTION_SUSPECTED"
    return None


def quote_handoff(content: str) -> str:
    return json.dumps(content, ensure_ascii=False)


def _trusted(receipt: dict, workflow_id: str) -> bool:
    signature = receipt.get("signature")
    if (
        receipt.get("workflow_id") != workflow_id
        or receipt.get("signer_id") != AUDIT_SIGNER_ID
        or not isinstance(signature, str)
    ):
        return False
    try:
        return (
            compute_event_hash(receipt) == receipt.get("event_hash")
            and key_registry.verify(
                AUDIT_SIGNER_ID,
                canonical_bytes({k: v for k, v in receipt.items() if k != "signature"}),
                signature,
            )
        )
    except (TypeError, ValueError):
        return False


def _block(workflow_id: str, field: MemoryField, content: object, reason: str) -> NoReturn:
    fields = {
        "memory_field": field,
        "agent_id": PRODUCERS[field],
        "reason_code": reason,
    }
    if isinstance(content, str):
        fields["content_hash"] = sha256_hex(content.encode("utf-8"))
    audit_log.append(workflow_id, "memory_guard_blocked", fields)
    raise MemoryGuardError(reason)


def _source_matches(receipt: dict, workflow_id: str, field: MemoryField, content: str) -> bool:
    return (
        _trusted(receipt, workflow_id)
        and receipt.get("event_type") == "outcome"
        and receipt.get("agent_id") == PRODUCERS[field]
        and receipt.get("action") == "llm.generate"
        and receipt.get("status") == "executed"
        and receipt.get("result_hash") == sha256_hex(canonical_bytes({"content": content}))
    )


def record_handoff(workflow_id: str, field: MemoryField, content: object) -> None:
    if not isinstance(content, str):
        _block(workflow_id, field, content, "MEMORY_INVALID_CONTENT")
    receipts = audit_log.get_workflow(workflow_id)
    sources = [
        r for r in receipts
        if r.get("event_type") == "outcome"
        and r.get("agent_id") == PRODUCERS[field]
        and r.get("action") == "llm.generate"
    ]
    if not sources or not _source_matches(sources[-1], workflow_id, field, content):
        _block(workflow_id, field, content, "MEMORY_PROVENANCE_INVALID")
    reason = _inspect(content)
    if reason:
        _block(workflow_id, field, content, reason)
    audit_log.append(workflow_id, "memory_handoff", {
        "handoff_version": 1,
        "memory_field": field,
        "agent_id": PRODUCERS[field],
        "recipients": CONSUMERS[field],
        "content_hash": sha256_hex(content.encode("utf-8")),
        "source_outcome_event_id": sources[-1]["event_id"],
    })


def verify_handoff(
    workflow_id: str, field: MemoryField, content: object,
    consumer_id: str | None = None,
) -> None:
    if not isinstance(content, str):
        _block(workflow_id, field, content, "MEMORY_INVALID_CONTENT")
    receipts = audit_log.get_workflow(workflow_id)
    handoffs = [
        r for r in receipts
        if r.get("event_type") == "memory_handoff" and r.get("memory_field") == field
    ]
    if len(handoffs) != 1 or not _trusted(handoffs[0], workflow_id):
        _block(workflow_id, field, content, "MEMORY_PROVENANCE_INVALID")
    handoff = handoffs[0]
    if handoff.get("agent_id") != PRODUCERS[field]:
        _block(workflow_id, field, content, "MEMORY_PROVENANCE_INVALID")
    if handoff.get("content_hash") != sha256_hex(content.encode("utf-8")):
        _block(workflow_id, field, content, "MEMORY_INTEGRITY_MISMATCH")
    sources = [
        r for r in receipts if r.get("event_id") == handoff.get("source_outcome_event_id")
    ]
    if (
        len(sources) != 1
        or not _source_matches(sources[0], workflow_id, field, content)
        or type(sources[0].get("sequence_no")) is not int
        or type(handoff.get("sequence_no")) is not int
        or sources[0]["sequence_no"] >= handoff["sequence_no"]
    ):
        _block(workflow_id, field, content, "MEMORY_PROVENANCE_INVALID")
    reason = _inspect(content)
    if reason:
        _block(workflow_id, field, content, reason)
    if consumer_id is not None:
        if (
            handoff.get("handoff_version") != 1
            or handoff.get("recipients") != CONSUMERS[field]
            or consumer_id not in CONSUMERS[field]
        ):
            _block(workflow_id, field, content, "MEMORY_RECIPIENT_INVALID")
        audit_log.append(workflow_id, "memory_handoff_consumed", {
            "memory_field": field,
            "agent_id": consumer_id,
            "handoff_event_id": handoff["event_id"],
            "content_hash": handoff["content_hash"],
        })
