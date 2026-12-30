import logging

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from auth.tokens import decode_token
from auth.users import ROLE_RANK, User, user_store

logger = logging.getLogger(__name__)
bearer_scheme = HTTPBearer(auto_error=False)


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> User:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    username = decode_token(credentials.credentials)
    if username is None:
        raise _unauthorized()
    try:
        user = user_store.get(username)
    except Exception:
        logger.exception("Auth user_store.get failed for username=%s", username)
        raise HTTPException(status_code=503, detail="Authentication service unavailable") from None
    # The role is always read from the store, never from the token.
    if user is None or user.disabled:
        raise _unauthorized()
    return user


def require_role(minimum: str):
    def dependency(user: User = Depends(get_current_user)) -> User:
        if ROLE_RANK.get(user.role, -1) < ROLE_RANK.get(minimum, -1):
            raise HTTPException(status_code=403, detail="Insufficient role")
        return user

    return dependency


require_viewer = require_role("viewer")
require_operator = require_role("operator")
require_admin = require_role("admin")