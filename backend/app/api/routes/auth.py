from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from auth.deps import get_current_user
from auth.passwords import DUMMY_HASH, verify_password
from auth.ratelimit import LoginLimiter
from auth.tokens import issue_token
from auth.users import User, user_store
from backend.app.core.config import settings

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
        raise HTTPException(status_code=503, detail="Authentication service unavailable") from None

    # Always run a password check, even for unknown users, so timing is similar.
    password_ok = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if user is None or user.disabled or not password_ok:
        limiter.record_failure(key)
        raise HTTPException(status_code=401, detail="Invalid credentials")

    limiter.reset(key)
    token, lifetime = issue_token(user.username)
    return LoginResponse(
        access_token=token, expires_in=lifetime, username=user.username, role=user.role
    )


@router.get("/me")
def me(user: User = Depends(get_current_user)):
    return {"username": user.username, "role": user.role}