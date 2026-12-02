import time
import hmac
import random
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Tuple

from fastapi import HTTPException, Response, status
from services.redis_layer import (
    revoke_token,
    revoke_all_user_sessions,
    is_session_revoked
)
from core.config import get_settings
from core.security import (
    create_access_token, 
    get_password_hash,
    verify_password,
    decode_access_token
)

from schemas.auth import (
    LoginRequest,
    RegisterRequest,
    ResendOTPRequest,
    VerifyOTPRequest,
    MessageResponse,
)


settings = get_settings()

user_db: Dict[str, Dict[str, Any]] = {}
otp_store: Dict[str, Dict[str, Any]] = {}
OTP_TTL_SECONDS = 300
RESEND_COOLDOWN_SECONDS = 45

REGISTER_MESSAGE = "If this emeil can be registered, a verification code has been sent"
RESEND_MESSAGE = "If this account exists, a verification code has been sent"


def _generate_otp() -> str:
    return f"{random.randint(100000, 999999)}"


def _send_otp(email: str, otp: str) -> None:
    if settings.DEBUG:
        print(f"OTP for {email}: {otp}")


def _store_otp(email: str, otp: str) -> None:
    now = datetime.now(timezone.utc)
    otp_store[email] = {
        "code": otp,
        "expires_at": now + timedelta(seconds=OTP_TTL_SECONDS),
        "last_sent_at": now,
    }

def _send_new_otp(email: str) -> None:
    otp = _generate_otp()
    _store_otp(email, otp)
    _send_otp(email, otp)


def _get_pending_otp(email: str) -> Dict[str, Any] | None:
    return otp_store.get(email)


def _cooldown_active(email: str) -> bool:
    pending = _get_pending_otp(email)
    if not pending:
        return False
    elapsed = (datetime.now(timezone.utc) - pending["last_sent_at"]).total_seconds()
    return elapsed < RESEND_COOLDOWN_SECONDS


def _create_auth_tokens(email: str) -> Tuple[str, str]:
    access_token = create_access_token(
        data={"sub": email},
        expires_delta=timedelta(minutes=settings.JWT.ACCESS_TOKEN_EXPIRE_MINUTES),
    )
    refresh_token = create_access_token(
        data={"sub": email, "type": "refresh"},
        expires_delta=timedelta(days=settings.JWT.REFRESHTOKEN_EXPIRE_DAYS),
    )
    return access_token, refresh_token


def _set_access_cookie(response: Response, access_token: str) -> None:
    response.set_cookie(
        "access_token",
        access_token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=int(settings.JWT.ACCESS_TOKEN_EXPIRE_MINUTES) * 60,
    )

def _set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    _set_access_cookie(response, access_token)
    response.set_cookie(
        "refresh_token",
        refresh_token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=60 * 60 * 24 * 30,
    )

def _revoke_cookie_token(token: str | None) -> None:
    if not token:
        return
    try:
        claims = decode_access_token(token)
    except HTTPException:
        return

    jti = claims.get("jti")
    ttl = int(claims["exp"]) - int(time.time())
    if jti and ttl > 0:
        revoke_token(jti, ttl, token)

def _subject_from_tokens(*tokens: str | None) -> str | None:
    """Return `sub` from the first cookie token that is still cryptographically valid."""
    for token in tokens:
        if not token:
            continue
        try:
            return decode_access_token(token)["sub"]
        except HTTPException:
            continue
    return None

def _clear_auth_cookies(response: Response) -> None:
    for name in ("access_token", "refresh_token"):
        response.delete_cookie(name, httponly=True, secure=False, samesite="lax")


def revoke_all_sessions_for(sub: str) -> bool:
    """Reusable by logout-all, password change, password reset, account compromise."""
    ttl = int(settings.JWT.REFRESHTOKEN_EXPIRE_DAYS)*24*60*60
    return revoke_all_user_sessions(sub, ttl)

def register_user(payload: RegisterRequest) -> MessageResponse:
    existing = user_db.get(payload.email)

    if existing is None:
        user_db[payload.email] = {
            "email": payload.email,
            "password_hash": get_password_hash(payload.password),
            "is_verified": False,
        }
        _send_new_otp(payload.email)
    else:
        get_password_hash(payload.password)
        if not existing["is_verified"] and not _cooldown_active(payload.email):
            _send_new_otp(payload.email)

    return MessageResponse(message=REGISTER_MESSAGE)

   
def login_user(payload: LoginRequest) -> MessageResponse:
    user = user_db.get(payload.email)
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    otp = _generate_otp()
    _store_otp(payload.email, otp)
    _send_otp(payload.email, otp)

    return MessageResponse(message="OTP sent to email.")


def verify_otp(payload: VerifyOTPRequest, response: Response) -> MessageResponse:
    user = user_db.get(payload.email)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    pending = _get_pending_otp(payload.email)
    if not pending or pending["code"] != payload.otp:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid OTP",
        )

    if pending["expires_at"] < datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OTP expired",
        )

    user["is_verified"] = True
    access_token, refresh_token = _create_auth_tokens(payload.email)
    _set_auth_cookies(response, access_token, refresh_token)

    return MessageResponse(message="OTP verified successfully.")


def resend_otp(payload: ResendOTPRequest) -> MessageResponse:
    # Unknown email, or still inside the cooldown: do nothing, answer the same way.
    if payload.email in user_db and not _cooldown_active(payload.email):
        _send_new_otp(payload.email)
    return MessageResponse(message=RESEND_MESSAGE)


def verify_otp(payload: VerifyOTPRequest, response: Response) -> MessageResponse:
    user = user_db.get(payload.email)
    pending = _get_pending_otp(payload.email)

    valid = (
        user is not None
        and pending is not None
        and hmac.compare_digest(pending["code"].encode(), payload.otp.encode())
        and pending["expires_at"] >= datetime.now(timezone.utc)
    )
    if not valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired OTP",
        )

    user["is_verified"] = True
    access_token, refresh_token = _create_auth_tokens(payload.email)
    _set_auth_cookies(response, access_token, refresh_token)

    return MessageResponse(message="OTP verified successfully.")


def refresh_session(refresh_token: str | None, response: Response) -> MessageResponse:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Session expired, please log in again",
    )
    if not refresh_token:
        raise unauthorized

    claims = decode_access_token(refresh_token)      # raises 401 on bad signature or expiry
    if claims.get("type") != "refresh":              # an access token must not work here
        raise unauthorized

    # Logged out, or logged out of all devices?
    if is_session_revoked(claims.get("jti"), claims["sub"], int(claims.get("iat", 0))):
        raise unauthorized

    # The user must still exist and be verified (becomes a DB lookup later)
    user = user_db.get(claims["sub"])
    if not user or not user["is_verified"]:
        raise unauthorized

    access_token = create_access_token(
        data={"sub": claims["sub"]},
        expires_delta=timedelta(minutes=settings.JWT.ACCESS_TOKEN_EXPIRE_MINUTES),
    )
    _set_access_cookie(response, access_token)
    return MessageResponse(message="Session refreshed.")


def logout_user(
    access_token: str | None, refresh_token: str | None, response: Response
) -> MessageResponse:
    _revoke_cookie_token(access_token)
    _revoke_cookie_token(refresh_token)
    _clear_auth_cookies(response)
    return MessageResponse(message="Logged out successfully.")

def logout_all_sessions(
        access_token: str | None,
        refresh_token: str | None,
        response: Response
) -> MessageResponse:
    # Unlike /logout this is an account action, so it must be authenticated:
    # silently "succeeding" for an anonymous caller would be misleading.

    sub = _subject_from_tokens(access_token, refresh_token)
    if sub is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated"
        )

    if not revoke_all_sessions_for(sub):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not revoke sessions, please retry",
        )

    _clear_auth_cookies(response)
    return MessageResponse(message="Logged out from all devices.")