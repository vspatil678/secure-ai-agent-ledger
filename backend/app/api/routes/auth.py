import logging

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from audit.system import record_system_event
from auth.deps import get_current_user
from auth.passwords import DUMMY_HASH, verify_password
from auth.ratelimit import LoginLimiter
from auth.tokens import issue_token
from auth.users import User, user_store
from backend.app.core.config import settings

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth", tags=["Auth"])

limiter = LoginLimiter(settings.LOGIN_MAX_FAILURES, settings.LOGIN_LOCKOUT_SECONDS)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    username: str
    role: str


@router.post("/login", response_model=LoginResponse)
def login(body: LoginRequest, request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    username = body.username.strip().lower()
    key = (request.client.host if request.client else "unknown", username)

    wait = limiter.blocked_for(key)
    if wait:
        raise HTTPException(
            status_code=429,
            detail="Too many failed attempts. Try again later.",
            headers={"Retry-After": str(wait)},
        )

    try:
        user = user_store.get(username)
    except Exception:
        logger.exception("Auth user_store.get failed for username=%s", username)
        raise HTTPException(status_code=503, detail="Authentication service unavailable") from None

    # Always run a password check, even for unknown users, so timing is similar.
    password_ok = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if user is None or user.disabled or not password_ok:
        limiter.record_failure(key)
        # Real accounts only: unknown usernames are never stored, because people
        # sometimes type a password into the username box.
        if user is not None and limiter.blocked_for(key):
            try:
                record_system_event(
                    "login_lockout",
                    {"username": user.username, "failed_attempts": settings.LOGIN_MAX_FAILURES},
                )
            except Exception:
                pass  # best effort: the lockout itself is enforced regardless
        raise HTTPException(status_code=401, detail="Invalid credentials")

    limiter.reset(key)
    try:
        record_system_event("login_succeeded", {"username": user.username, "role": user.role})
    except Exception:
        logger.exception("Could not record login_succeeded for username=%s", user.username)
        raise HTTPException(
            status_code=503, detail="Sign-in is unavailable because the audit log is down."
        ) from None
    token, lifetime = issue_token(user.username)
    return LoginResponse(
        access_token=token, expires_in=lifetime, username=user.username, role=user.role
    )


@router.get("/me")
def me(user: User = Depends(get_current_user)):
    return {"username": user.username, "role": user.role}