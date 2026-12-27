from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt

from backend.app.core.config import settings

ALGORITHM = "HS256"
AUDIENCE = "ai-agent-ledger-api"
MIN_SECRET_LENGTH = 32


def validate_config() -> None:
    if len(settings.AUTH_JWT_SECRET) < MIN_SECRET_LENGTH:
        raise RuntimeError("AUTH_JWT_SECRET must be set to at least 32 characters")
    if not 1 <= settings.AUTH_TOKEN_TTL_MINUTES <= 120:
        raise RuntimeError("AUTH_TOKEN_TTL_MINUTES must be between 1 and 120")


def issue_token(username: str) -> tuple[str, int]:
    """Returns (token, lifetime in seconds). The role is deliberately not in the token."""
    now = datetime.now(timezone.utc)
    ttl = timedelta(minutes=settings.AUTH_TOKEN_TTL_MINUTES)
    claims = {
        "sub": username,
        "iss": settings.AUTH_JWT_ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + ttl,
        "jti": str(uuid4()),
    }
    token = jwt.encode(claims, settings.AUTH_JWT_SECRET, algorithm=ALGORITHM)
    return token, int(ttl.total_seconds())


def decode_token(token: str) -> str | None:
    """Returns the username, or None for any invalid, expired or mismatched token."""
    try:
        claims = jwt.decode(
            token,
            settings.AUTH_JWT_SECRET,
            algorithms=[ALGORITHM],
            audience=AUDIENCE,
            issuer=settings.AUTH_JWT_ISSUER,
            options={"require": ["exp", "iat", "sub", "iss", "aud"]},
        )
    except jwt.PyJWTError:
        return None
    subject = claims.get("sub")
    return subject if isinstance(subject, str) and subject else None