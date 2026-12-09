from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .core import Session, settings
from .models import User


passwords = PasswordHasher()
bearer = HTTPBearer(auto_error=False)


def issue_token(user):
    return jwt.encode(
        {"sub": str(user.id), "exp": datetime.now(UTC) + timedelta(hours=1), "ver": user.token_version},
        settings.jwt_secret.get_secret_value(),
        algorithm="HS256",
    )


async def authenticate(token):
    try:
        claims = jwt.decode(
            token, settings.jwt_secret.get_secret_value(),
            algorithms=["HS256"], options={"require": ["exp", "sub"]},
        )
        user_id = int(claims["sub"])
    except (jwt.InvalidTokenError, ValueError, TypeError):
        return None
    async with Session() as session:
        user = await session.get(User, user_id)
        return user if user and claims.get("ver", 0) == user.token_version else None


async def current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    user = await authenticate(credentials.credentials) if credentials else None
    if not user or user.role not in {"admin", "analyst"}:
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
    return user
