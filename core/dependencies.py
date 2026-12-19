import time
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.security import decode_access_token
from db.models import User
from db.session import get_db
from infrastructure.redis.token_cache import fetch_token_data
from infrastructure.redis.revocation import is_session_revoked


def get_current_user(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    token = request.cookies.get("access_token")
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")

    # Penetration shield: verify signature + exp locally (pure CPU, no Redis/DB),
    # so forged or garbage tokens can never create cache keys.
    claims = decode_access_token(token)
    if claims.get("type") != "access":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token type")

    # Denylist BEFORE the cache: a cache hit must never resurrect a revoked token.
    if is_session_revoked(claims.get("jti"), claims["sub"], int(claims.get("iat", 0))):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Token revoked")

    def loader(_: str) -> dict[str, Any] | None:
        user = db.scalar(select(User).where(User.email == claims["sub"]))
        if not user or not user.is_verified:
            return None
        return {"user_id": user.id, "email": user.email}

    data = fetch_token_data(token, loader, max_ttl=int(claims["exp"]) - int(time.time()))
    if data is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token")
    return data