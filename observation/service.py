import base64
import hmac
import json
import logging
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from authorization.crypto import canonical_bytes, sha256_hex
from gateway.tools import ToolRegistry, default_registry
from observation.checkpoints import valid_gateway_receipt
from verification.keys import PublicKeyVerifier

logger = logging.getLogger(__name__)
MAX_EVENTS = 5000


class ToolInvocation(BaseModel):
    workflow_id: str = Field(min_length=1, max_length=200)
    request_id: str = Field(min_length=1, max_length=128)
    intent_event_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    arguments: dict = Field(default_factory=dict)


class CheckpointHead(BaseModel):
    workflow_id: str = Field(min_length=1, max_length=200)
    sequence_no: int = Field(ge=1)
    event_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


def _signed(key: Ed25519PrivateKey, fields: dict) -> dict:
    record = {
        **fields,
        "signer_id": "tool-observer",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    return {
        **record,
        "signature": base64.b64encode(key.sign(canonical_bytes(record))).decode("ascii"),
    }


def _load_key() -> Ed25519PrivateKey:
    path = os.getenv("OBSERVER_KEY_FILE", "")
    password = os.getenv("OBSERVER_KEY_PASSPHRASE", "")
    if not path or not password:
        raise ValueError("OBSERVER_KEY_FILE and OBSERVER_KEY_PASSPHRASE are required")
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password.encode("utf-8"))
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Observer key must be an Ed25519 private key")
    return key


def _invoke_model(arguments: dict) -> dict:
    from backend.app.core.config import settings
    from llm.factory import create_llm, llm_identity, settings_for_provider

    provider, model, prompt = (
        arguments.get("provider"), arguments.get("model"), arguments.get("prompt")
    )
    if (
        not isinstance(provider, str) or not isinstance(model, str)
        or not isinstance(prompt, str) or len(prompt) > 200_000
    ):
        raise ValueError("Invalid model request")
    selected = settings_for_provider(settings, provider)
    if llm_identity(selected)["llm_model"] != model:
        raise ValueError("Observer model configuration does not match request")
    return {"content": create_llm(selected).invoke(prompt).content}


def create_app(
    db_path: str | None = None,
    private_key: Ed25519PrivateKey | None = None,
    execute_token: str | None = None,
    read_token: str | None = None,
    registry: ToolRegistry | None = None,
    checkpoint_token: str | None = None,
    gateway_public_key: str | None = None,
) -> FastAPI:
    path = db_path if db_path is not None else os.getenv("OBSERVER_DB_PATH", "")
    write_secret = execute_token if execute_token is not None else os.getenv("OBSERVER_EXECUTE_TOKEN", "")
    read_secret = read_token if read_token is not None else os.getenv("OBSERVER_READ_TOKEN", "")
    if not path or path == ":memory:":
        raise ValueError("OBSERVER_DB_PATH must name a persistent SQLite database")
    if (
        len(write_secret) < 32 or len(read_secret) < 32
        or not write_secret.isascii() or not read_secret.isascii()
        or hmac.compare_digest(write_secret, read_secret)
    ):
        raise ValueError("Observer execute and read tokens must be distinct ASCII secrets of at least 32 characters")
    key = private_key if private_key is not None else _load_key()
    checkpoint_secret = checkpoint_token if checkpoint_token is not None else os.getenv("OBSERVER_CHECKPOINT_WRITE_TOKEN", "")
    gateway_key = gateway_public_key if gateway_public_key is not None else os.getenv("OBSERVER_GATEWAY_PUBLIC_KEY", "")
    if bool(checkpoint_secret) != bool(gateway_key):
        raise ValueError("Checkpoint write token and gateway public key must be configured together")
    if checkpoint_secret and (
        len(checkpoint_secret) < 32 or not checkpoint_secret.isascii()
        or hmac.compare_digest(checkpoint_secret, write_secret)
        or hmac.compare_digest(checkpoint_secret, read_secret)
    ):
        raise ValueError("Checkpoint write token must be a distinct ASCII secret of at least 32 characters")
    gateway_verifier = PublicKeyVerifier(gateway_key) if gateway_key else None
    tools = registry if registry is not None else default_registry()
    if registry is None:
        tools.register("llm.generate", _invoke_model)

    def connect():
        return sqlite3.connect(path, timeout=5)

    with connect() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS observations ("
            "request_id TEXT PRIMARY KEY, workflow_id TEXT NOT NULL, "
            "started TEXT NOT NULL, finished TEXT)"
        )
        db.execute("CREATE INDEX IF NOT EXISTS observations_workflow ON observations (workflow_id)")
        if gateway_verifier is not None:
            db.execute(
                "CREATE TABLE IF NOT EXISTS checkpoints (workflow_id TEXT NOT NULL, "
                "sequence_no INTEGER NOT NULL, event_hash TEXT NOT NULL, attestation TEXT NOT NULL, "
                "PRIMARY KEY (workflow_id, sequence_no))"
            )

    def require(secret: str, authorization: str):
        if not hmac.compare_digest(
            authorization.encode("utf-8"), f"Bearer {secret}".encode("ascii")
        ):
            raise HTTPException(status_code=401, detail="Invalid observer credentials")

    def require_execute(authorization: str = Header(default="")):
        require(write_secret, authorization)

    def require_read(authorization: str = Header(default="")):
        require(read_secret, authorization)

    def require_checkpoint(authorization: str = Header(default="")):
        if gateway_verifier is None:
            raise HTTPException(status_code=503, detail="Checkpoint service is not configured")
        require(checkpoint_secret, authorization)

    app = FastAPI(title="Tool Observer", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/checkpoints", dependencies=[Depends(require_checkpoint)])
    def checkpoint(receipt: dict):
        if gateway_verifier is None or not valid_gateway_receipt(receipt, gateway_verifier):
            raise HTTPException(status_code=422, detail="Invalid gateway receipt")
        workflow_id, seq, event_hash = receipt["workflow_id"], receipt["sequence_no"], receipt["event_hash"]
        attestation = _signed(key, {
            "phase": "receipt_checkpoint", "workflow_id": workflow_id,
            "sequence_no": seq, "event_hash": event_hash,
        })
        try:
            with connect() as db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute(
                    "SELECT event_hash, attestation FROM checkpoints WHERE workflow_id = ? AND sequence_no = ?",
                    (workflow_id, seq),
                ).fetchone()
                if row is not None:
                    if row[0] != event_hash:
                        raise HTTPException(status_code=409, detail="Conflicting checkpoint")
                    return json.loads(row[1])
                last = db.execute(
                    "SELECT MAX(sequence_no) FROM checkpoints WHERE workflow_id = ?",
                    (workflow_id,),
                ).fetchone()[0]
                if seq != (last or 0) + 1:
                    raise HTTPException(status_code=409, detail="Checkpoint sequence is incomplete")
                db.execute(
                    "INSERT INTO checkpoints (workflow_id, sequence_no, event_hash, attestation) VALUES (?, ?, ?, ?)",
                    (workflow_id, seq, event_hash, json.dumps(attestation)),
                )
                return attestation
        except sqlite3.Error:
            logger.exception("Could not persist receipt checkpoint")
            raise HTTPException(status_code=503, detail="Checkpoint storage unavailable") from None

    @app.get("/workflows/{workflow_id}/checkpoints", dependencies=[Depends(require_read)])
    def checkpoints(workflow_id: str):
        if gateway_verifier is None:
            raise HTTPException(status_code=503, detail="Checkpoint service is not configured")
        try:
            with connect() as db:
                rows = db.execute(
                    "SELECT attestation FROM checkpoints WHERE workflow_id = ? ORDER BY sequence_no LIMIT ?",
                    (workflow_id, MAX_EVENTS + 1),
                ).fetchall()
        except sqlite3.Error:
            logger.exception("Could not read receipt checkpoints")
            raise HTTPException(status_code=503, detail="Checkpoint storage unavailable") from None
        if len(rows) > MAX_EVENTS:
            raise HTTPException(status_code=413, detail="Too many checkpoints")
        return {"workflow_id": workflow_id, "checkpoints": [json.loads(row[0]) for row in rows]}

    @app.post("/checkpoints/head", dependencies=[Depends(require_checkpoint)])
    def confirm_checkpoint_head(expected: CheckpointHead):
        try:
            with connect() as db:
                row = db.execute(
                    "SELECT sequence_no, event_hash FROM checkpoints WHERE workflow_id = ? "
                    "ORDER BY sequence_no DESC LIMIT 1",
                    (expected.workflow_id,),
                ).fetchone()
        except sqlite3.Error:
            logger.exception("Could not confirm checkpoint head")
            raise HTTPException(status_code=503, detail="Checkpoint storage unavailable") from None
        if row is None or row != (expected.sequence_no, expected.event_hash):
            raise HTTPException(status_code=409, detail="Checkpoint head differs from expected evidence")
        return _signed(key, {"phase": "checkpoint_head", **expected.model_dump()})

    @app.post("/execute", dependencies=[Depends(require_execute)])
    def execute(request: ToolInvocation):
        fields = {
            "workflow_id": request.workflow_id,
            "request_id": request.request_id,
            "intent_event_id": request.intent_event_id,
            "agent_id": request.agent_id,
            "action": request.action,
            "request_hash": sha256_hex(canonical_bytes(request.arguments)),
        }
        started = _signed(key, {**fields, "phase": "started"})
        try:
            with connect() as db:
                db.execute(
                    "INSERT INTO observations (request_id, workflow_id, started) VALUES (?, ?, ?)",
                    (request.request_id, request.workflow_id, json.dumps(started)),
                )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Request already observed") from None
        except sqlite3.Error:
            logger.exception("Could not persist observer start record")
            raise HTTPException(status_code=503, detail="Observer storage unavailable") from None

        tool = tools.get(request.action)
        status, reason, output = "executed", "OK", {}
        if tool is None:
            status, reason = "denied", "UNKNOWN_TOOL"
        else:
            try:
                output = tool(request.arguments)
            except ValueError:
                status, reason = "error", "INVALID_ARGUMENTS"
            except Exception:
                logger.error("Observed tool execution failed")
                status, reason = "error", "TOOL_ERROR"

        finished = _signed(key, {
            **fields,
            "phase": "finished",
            "status": status,
            "reason_code": reason,
            "result_hash": sha256_hex(canonical_bytes(output)),
        })
        try:
            with connect() as db:
                db.execute(
                    "UPDATE observations SET finished = ? WHERE request_id = ?",
                    (json.dumps(finished), request.request_id),
                )
        except sqlite3.Error:
            logger.exception("Could not persist observer finish record")
            raise HTTPException(status_code=503, detail="Tool outcome could not be recorded") from None
        return {"status": status, "reason_code": reason, "output": output, "started": started, "finished": finished}

    @app.get("/workflows/{workflow_id}/evidence", dependencies=[Depends(require_read)])
    def evidence(workflow_id: str):
        try:
            with connect() as db:
                rows = db.execute(
                    "SELECT started, finished FROM observations WHERE workflow_id = ? "
                    "ORDER BY rowid LIMIT ?",
                    (workflow_id, MAX_EVENTS + 1),
                ).fetchall()
        except sqlite3.Error:
            logger.exception("Could not read observer evidence")
            raise HTTPException(status_code=503, detail="Observer storage unavailable") from None
        if len(rows) > MAX_EVENTS:
            raise HTTPException(status_code=413, detail="Too many observed operations")
        return {
            "workflow_id": workflow_id,
            "observations": [
                {"started": json.loads(started), "finished": json.loads(finished) if finished else None}
                for started, finished in rows
            ],
        }

    return app
