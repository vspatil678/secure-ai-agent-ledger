from urllib.parse import urlparse

import httpx


class VerifierError(Exception):
    """The independent verifier is unavailable or returned an unusable report."""


class VerifierClient:
    def __init__(
        self, url: str, token: str, transport: httpx.BaseTransport | None = None,
    ):
        parsed = urlparse(url)
        if (
            not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment
            or (parsed.scheme != "https" and not (
                parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
            ))
        ):
            raise VerifierError("Verifier URL must use HTTPS or local HTTP")
        if len(token) < 32 or not token.isascii():
            raise VerifierError("Verifier token is missing or invalid")
        self._url, self._token, self._transport = url.rstrip("/"), token, transport

    def require_complete_capabilities(self) -> None:
        try:
            with httpx.Client(timeout=10, transport=self._transport) as client:
                response = client.get(
                    f"{self._url}/capabilities",
                    headers={"Authorization": f"Bearer {self._token}"},
                )
                response.raise_for_status()
                capabilities = response.json()
            if not isinstance(capabilities, dict) or any(
                capabilities.get(name) is not True
                for name in ("observation", "checkpoints", "authority", "anchors")
            ):
                raise VerifierError("Required independent checks are not configured")
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            raise VerifierError("Independent verifier readiness check failed") from exc

    def verify(self, workflow_id: str, receipts: list[dict], batches: list[dict]) -> dict:
        try:
            with httpx.Client(timeout=30, transport=self._transport) as client:
                response = client.post(
                    f"{self._url}/verify",
                    headers={"Authorization": f"Bearer {self._token}"},
                    json={"workflow_id": workflow_id, "receipts": receipts, "batches": batches},
                )
                response.raise_for_status()
                report = response.json()
            findings = report["findings"]
            if "checkpoint_status" not in report:
                report["checkpoint_status"] = "not_checked"
                report["checkpoint_count"] = None
            if (
                report.get("workflow_id") != workflow_id
                or report.get("independent_tool_observation") != "checked"
                or report.get("anchor_status") not in {"checked", "not_checked"}
                or report.get("independent_authority") not in {
                    "checked", "partial", "not_checked", "not_applicable",
                }
                or report.get("checkpoint_status") not in {
                    "checked", "partial", "not_checked", "not_applicable",
                }
                or (report.get("checkpoint_count") is not None and (
                    type(report["checkpoint_count"]) is not int or report["checkpoint_count"] < 0
                ))
                or (report["checkpoint_status"] != "not_checked" and report.get("checkpoint_count") is None)
                or type(report.get("observed_operations")) is not int
                or report["observed_operations"] < 0
                or type(report.get("anchored_batches")) is not int
                or report["anchored_batches"] < 0
                or not isinstance(findings, list)
                or any(not isinstance(f, dict) or not isinstance(f.get("code"), str) for f in findings)
                or type(report.get("no_findings")) is not bool
                or report["no_findings"] != (not findings)
            ):
                raise VerifierError("Independent verification report is incomplete")
            return report
        except (httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
            raise VerifierError("Independent verification is unavailable") from exc
