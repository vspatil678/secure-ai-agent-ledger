import logging

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query

from agents.orchestration import persistent_memory
from agents.orchestration.persistent_memory import PersistentMemoryError
from auth.deps import require_admin, require_operator, require_viewer
from auth.users import User
from backend.app.core.config import settings
from observation.client import ObserverError

router = APIRouter(prefix="/memory", tags=["Persistent memory"])
logger = logging.getLogger(__name__)


def memory_service():
    return persistent_memory.get_memory_service()


@router.get("")
def list_memory(
    limit: int = Query(default=50, ge=1, le=100),
    user: User = Depends(require_viewer),
):
    if not settings.MEMORY_ENABLED:
        return {"enabled": False, "entries": []}
    try:
        entries = memory_service().list_entries(user.username, user.role == "admin", limit)
        return {"enabled": True, "entries": entries}
    except PersistentMemoryError as exc:
        logger.warning("Memory listing rejected: %s", exc)
        raise HTTPException(status_code=exc.status, detail=str(exc)) from None
    except (psycopg.Error, ObserverError):
        logger.exception("Memory listing storage or witness unavailable")
        raise HTTPException(status_code=503, detail="Memory storage or audit witness unavailable") from None


@router.post("/{memory_id}/approve")
def approve_memory(memory_id: str, user: User = Depends(require_admin)):
    try:
        memory_service().approve(memory_id, user.username)
    except PersistentMemoryError as exc:
        logger.warning("Memory approval rejected for %s: %s", memory_id, exc)
        raise HTTPException(status_code=exc.status, detail=str(exc)) from None
    except (psycopg.Error, ObserverError):
        logger.exception("Memory approval storage or witness unavailable")
        raise HTTPException(status_code=503, detail="Memory storage or audit witness unavailable") from None
    return {"memory_id": memory_id, "status": "approved"}


@router.post("/{memory_id}/revoke")
def revoke_memory(memory_id: str, user: User = Depends(require_operator)):
    try:
        memory_service().revoke(memory_id, user.username, user.role == "admin")
    except PersistentMemoryError as exc:
        logger.warning("Memory revocation rejected for %s: %s", memory_id, exc)
        raise HTTPException(status_code=exc.status, detail=str(exc)) from None
    except (psycopg.Error, ObserverError):
        logger.exception("Memory revocation storage or witness unavailable")
        raise HTTPException(status_code=503, detail="Memory storage or audit witness unavailable") from None
    return {"memory_id": memory_id, "status": "revoked"}
