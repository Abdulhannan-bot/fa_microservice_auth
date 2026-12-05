import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any

from fastapi import HTTPException, status
from jose import JWTError, jwt
from pwdlib import PasswordHash

from core.config import get_settings

settings = get_settings()
_password_hash = PasswordHash.recommended()  # Argon2id


def get_password_hash(password: str) -> str:
    return _password_hash.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return _password_hash.verify(plain_password, hashed_password)


@lru_cache
def _get_private_key() -> str:
    private_key = settings.JWT.load_private_key()
    if not private_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="JWT private key not configured",
        )
    return private_key


@lru_cache
def _get_public_key() -> str:
    public_key = settings.JWT.load_public_key()
    if not public_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="JWT public key not configured",
        )
    return public_key


def create_access_token(data: dict[str, Any], expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    if expires_delta is None:
        expires_delta = timedelta(minutes=settings.JWT.ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode.update({"exp": now + expires_delta, "iat": now, "jti": uuid.uuid4().hex})
    return jwt.encode(to_encode, _get_private_key(), algorithm=settings.JWT.ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(
            token,
            _get_public_key(),
            algorithms=[settings.JWT.ALGORITHM],
            options={
                "require_exp": True,
                "require_iat": True,
                "require_sub": True,
                "require_jti": True,
            },
        )
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
        ) from exc