from urllib.parse import quote, urlparse

import httpx
from authorization.crypto import canonical_bytes, sha256_hex
from gateway.models import ToolRequest, ToolResult
from observation.evidence import ObservationVerifier


class ObserverError(Exception):
    """The observer could not safely execute or attest an operation."""


class ObserverOutcomeUnknown(ObserverError):
    """The observer request may have executed despite a missing trustworthy response."""


def _validate_connection(url: str, token: str) -> None:
    parsed = urlparse(url)
    if (
        not parsed.hostname or parsed.username or parsed.password
        or parsed.query or parsed.fragment
        or (parsed.scheme != "https" and not (
            parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        ))
    ):
        raise ObserverError("Observer URL must use HTTPS or local HTTP")
    if len(token) < 32 or not token.isascii():
        raise ObserverError("Observer token is missing or invalid")


class ObserverClient:
    def __init__(
        self, url: str, token: str, public_key_b64: str,
        transport: httpx.BaseTransport | None = None,
    ):
        _validate_connection(url, token)
        try:
            self._verifier = ObservationVerifier(public_key_b64)
        except ValueError as exc:
            raise ObserverError("Observer public key is missing or invalid") from exc
        self._url = url.rstrip("/")
        self._token = token
        self._transport = transport

    def _verify(self, record: dict, expected: dict) -> None:
        if any(record.get(k) != v for k, v in expected.items()):
            raise ObserverError("Observer evidence does not match the request")
        if not self._verifier.verify(record):
            raise ObserverError("Observer evidence signature is invalid")

    def execute(self, request: ToolRequest, intent_event_id: str) -> ToolResult:
        data = {
            "workflow_id": request.workflow_id,
            "request_id": request.request_id,
            "intent_event_id": intent_event_id,
            "agent_id": request.agent_id,
            "action": request.action,
            "arguments": request.arguments,
        }
        try:
            timeout = httpx.Timeout(15, read=300 if request.action == "llm.generate" else 15)
            with httpx.Client(timeout=timeout, transport=self._transport) as client:
                response = client.post(
                    f"{self._url}/execute",
                    headers={"Authorization": f"Bearer {self._token}"},
                    json=data,
                )
                response.raise_for_status()
                body = response.json()
            status, reason, output = body["status"], body["reason_code"], body["output"]
            started, finished = body["started"], body["finished"]
            if (
                status not in {"executed", "denied", "error"}
                or not isinstance(reason, str) or not isinstance(output, dict)
                or not isinstance(started, dict) or not isinstance(finished, dict)
            ):
                raise ObserverError("Observer returned malformed evidence")
            expected = {key: value for key, value in data.items() if key != "arguments"}
            expected["request_hash"] = sha256_hex(canonical_bytes(request.arguments))
            self._verify(started, {**expected, "phase": "started"})
            self._verify(finished, {
                **expected, "phase": "finished", "status": status, "reason_code": reason,
                "result_hash": sha256_hex(canonical_bytes(output)),
            })
        except (ObserverError, httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
            raise ObserverOutcomeUnknown("Observer outcome cannot be confirmed") from exc
        return ToolResult(
            status=status, reason_code=reason, output=output,
            observation={"started": started, "finished": finished},
        )


class ObserverEvidenceClient:
    def __init__(
        self, url: str, token: str, public_key_b64: str,
        transport: httpx.BaseTransport | None = None,
    ):
        _validate_connection(url, token)
        try:
            self.verifier = ObservationVerifier(public_key_b64)
        except ValueError as exc:
            raise ObserverError("Observer public key is missing or invalid") from exc
        self._url, self._token, self._transport = url.rstrip("/"), token, transport

    def get_workflow(self, workflow_id: str) -> list[dict]:
        try:
            with httpx.Client(timeout=15, transport=self._transport) as client:
                response = client.get(
                    f"{self._url}/workflows/{quote(workflow_id, safe='')}/evidence",
                    headers={"Authorization": f"Bearer {self._token}"},
                )
                response.raise_for_status()
                body = response.json()
            observations = body["observations"]
            if body.get("workflow_id") != workflow_id or not isinstance(observations, list):
                raise ObserverError("Observer evidence response is malformed")
            return observations
        except (httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
            raise ObserverError("Observer evidence is unavailable") from exc

    def get_checkpoints(self, workflow_id: str) -> list[dict]:
        try:
            with httpx.Client(timeout=15, transport=self._transport) as client:
                response = client.get(
                    f"{self._url}/workflows/{quote(workflow_id, safe='')}/checkpoints",
                    headers={"Authorization": f"Bearer {self._token}"},
                )
                response.raise_for_status()
                body = response.json()
            if body.get("workflow_id") != workflow_id or not isinstance(body.get("checkpoints"), list):
                raise ObserverError("Checkpoint response is malformed")
            return body["checkpoints"]
        except (httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
            raise ObserverError("Checkpoint evidence is unavailable") from exc


class CheckpointClient:
    def __init__(self, url: str, token: str, public_key_b64: str, transport: httpx.BaseTransport | None = None):
        _validate_connection(url, token)
        try:
            self._verifier = ObservationVerifier(public_key_b64)
        except ValueError as exc:
            raise ObserverError("Checkpoint public key is missing or invalid") from exc
        self._url, self._token, self._transport = url.rstrip("/"), token, transport

    def record(self, receipt: dict) -> None:
        self._confirm(receipt, "/checkpoints", "receipt_checkpoint")

    def confirm_head(self, receipt: dict) -> None:
        self._confirm(
            {key: receipt[key] for key in ("workflow_id", "sequence_no", "event_hash")},
            "/checkpoints/head", "checkpoint_head",
        )

    def _confirm(self, receipt: dict, path: str, phase: str) -> None:
        try:
            with httpx.Client(timeout=15, transport=self._transport) as client:
                response = client.post(
                    f"{self._url}{path}",
                    headers={"Authorization": f"Bearer {self._token}"},
                    json=receipt,
                )
                response.raise_for_status()
                checkpoint = response.json()
            if (
                not self._verifier.verify(checkpoint)
                or checkpoint.get("phase") != phase
                or any(checkpoint.get(k) != receipt.get(k) for k in ("workflow_id", "sequence_no", "event_hash"))
            ):
                raise ObserverError("Checkpoint acknowledgement is invalid")
        except (httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
            raise ObserverError("Checkpoint could not be confirmed") from exc
