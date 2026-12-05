import hmac
import logging
import secrets
import hashlib
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from fastapi import HTTPException, Response, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from core.config import get_settings
from core.security import (
    create_access_token,
    decode_access_token,
    get_password_hash,
    verify_password,
)
from db.models import utcnow
from repositories import (
    otp_repository as otps,
    user_repository as users
)
from schemas.auth import (
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    ResendOTPRequest,
    VerifyOTPRequest,
)
from services.redis_layer import (
    is_session_revoked,
    revoke_all_user_sessions,
    revoke_token,
)

settings = get_settings()
logger = logging.getLogger(__name__)

# TODO: replace both with the DB (users) and Redis (OTPs with TTL). They are
# per-process, so they break with multiple workers and are lost on restart.
user_db: dict[str, dict[str, Any]] = {}
otp_store: dict[str, dict[str, Any]] = {}

OTP_PURPOSE_AUTH = "auth"
OTP_TTL_SECONDS = 300
RESEND_COOLDOWN_SECONDS = 45
MAX_OTP_ATTEMPTS = 5
REFRESH_COOKIE_PATH = "/auth"

REGISTER_MESSAGE = "If this email can be registered, a verification code has been sent."
RESEND_MESSAGE = "If this account exists, a verification code has been sent."

# Verified against when the email is unknown, so response time doesn't reveal
# whether an account exists.
_DUMMY_HASH = get_password_hash("timing-equalisation-only")


# ------------------------------------------------------------------ OTP
def _generate_otp() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"

def _hash_otp(user_id: int, otp: str) -> str:
    """HMAC with a server-side pepper; bound to the user so equal codes hash differently."""
    return hmac.new(
        settings.OTP_PEPPER.get_secret_value().encode(),
        f"{user_id}:{otp}".encode(),
        hashlib.sha256
    ).hexdigest()

def _send_otp(email: str, otp: str) -> None:
    # TODO: enqueue a Celery task (services/tasks.py) instead of sending inline.
    if settings.DEBUG:
        logger.debug("OTP for %s: %s", email, otp)

def _cooldown_active(db: Session, user_id: int) -> bool:
    otp = otps.get(db, user_id, OTP_PURPOSE_AUTH)
    if otp is None:
        return False
    return (utcnow() - otp.last_sent_at).total_seconds() < RESEND_COOLDOWN_SECONDS


def _issue_otp(db: Session, user_id: int, email: str) -> None:
    now = utcnow()
    code = _generate_otp()
    try:
        otps.upsert(
            db,
            user_id=user_id,
            purpose=OTP_PURPOSE_AUTH,
            code_hash=_hash_otp(user_id,code),
            expires_at=now+timedelta(seconds=OTP_TTL_SECONDS),
            now=now
        )
        db.commit()
    except InterruptedError:
        # A concurrent request inserted the row first; its code stays valid.
        db.rollback()
        logger.info("Concurrent OTP issue for user %s; keeping existing code", user_id)
        return
    _send_otp(email, code)


# --------------------------------------------------------------- tokens
def _create_auth_tokens(email: str) -> tuple[str, str]:
    access_token = create_access_token(
        data={"sub": email, "type": "access"},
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
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        max_age=settings.JWT.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )


def _set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    _set_access_cookie(response, access_token)
    response.set_cookie(
        "refresh_token",
        refresh_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        max_age=settings.JWT.REFRESHTOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        path=REFRESH_COOKIE_PATH,  # only sent to /auth/* endpoints
    )


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(
        "access_token", path="/", httponly=True, secure=settings.COOKIE_SECURE, samesite="lax"
    )
    response.delete_cookie(
        "refresh_token",
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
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


def revoke_all_sessions_for(sub: str) -> bool:
    """Reusable by logout-all, password change, password reset, account compromise."""
    ttl = int(settings.JWT.REFRESHTOKEN_EXPIRE_DAYS) * 24 * 60 * 60
    return revoke_all_user_sessions(sub, ttl)


# ------------------------------------------------------------- use cases
def register_user(db: Session, payload: RegisterRequest) -> MessageResponse:
    # Always hash first: equalises timing between new and existing emails, and
    # keeps the CPU-heavy work outside any DB transaction.
    password_hash = get_password_hash(payload.password)
    user = users.get_user_email(Session, payload.email)
    created = False

    if user is None:
        try:
            user = users.create(db, payload.email, password_hash)
            db.commit()
            created = True
        except IntegrityError:
            # Lost a race with a concurrent registration of the same email.
            db.rollback()
            user = users.get_by_email(db, payload.email)

    if user is not None and (
        created or (not user.is_verified and not _cooldown_active(db, user.user_id))
    ):
        _issue_otp(db, user.id, payload.email)

    return MessageResponse(message=REGISTER_MESSAGE)


def login_user(db: Session, payload: LoginRequest) -> MessageResponse:
    user = users.get_user_email(db, payload.email)
    user_id = user.id if user else None
    stored_hash = user.password_hash if user else _DUMMY_HASH
    db.rollback() # return the pooled connection before the CPU-heavy hash check

    password_ok = verify_password(payload.password, stored_hash)
    if not user_id or not password_ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    if not _cooldown_active(db, user_id):
        _issue_otp(db, user_id, payload.email)

    return MessageResponse(message="OTP sent to email.")


def verify_otp(db: Session, payload: VerifyOTPRequest, response: Response) -> MessageResponse:
    now = utcnow()
    user = users.get_user_email(payload.email)
    candidate = _hash_otp(user.id if user else 0, payload.otp)
    # Row lock serialises concurrent guesses so the attempt counter can't be bypassed.
    otp = otps.get(db, user.id, OTP_PURPOSE_AUTH, for_update=True)

    valid = False

    if otp is not None:
        if otp.expires_at < now and otp.attempts >= MAX_OTP_ATTEMPTS:
            otps.delete(db, otp) # dead OTP: force the user to request a new one
        elif hmac.compare_digest(otp.code_hash, candidate):
            valid = True
        else:
            otp.attempts += 1

    if not valid:
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired OTP",
        )

    otps.delete(db, otp)  # single-use
    user.is_verified = True
    db.commit()

    access_token, refresh_token = _create_auth_tokens(payload.email)
    _set_auth_cookies(response, access_token, refresh_token)

    return MessageResponse(message="OTP verified successfully.")


def resend_otp(db: Session, payload: ResendOTPRequest) -> MessageResponse:
    # Unknown email, or still inside the cooldown: do nothing, answer the same way.
    user = users.get_by_email(db, payload.email)
    if user is not None and not _cooldown_active(db, user.id):
        _issue_otp(db, user.id, payload.email)
    return MessageResponse(message=RESEND_MESSAGE)


def refresh_session(db: Session, refresh_token: str | None, response: Response) -> MessageResponse:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Session expired, please log in again",
    )
    if not refresh_token:
        raise unauthorized

    claims = decode_access_token(refresh_token)  # raises 401 on bad signature or expiry
    if claims.get("type") != "refresh":  # an access token must not work here
        raise unauthorized

    if is_session_revoked(claims.get("jti"), claims["sub"], int(claims.get("iat", 0))):
        raise unauthorized

    user = users.get_user_email(db, claims["sub"])
    if not user or not user.is_verified:
        raise unauthorized

    access_token = create_access_token(
        data={"sub": claims["sub"], "type": "access"},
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
    access_token: str | None, refresh_token: str | None, response: Response
) -> MessageResponse:
    # An account action, so it must be authenticated.
    sub = _subject_from_tokens(access_token, refresh_token)
    if sub is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )

    if not revoke_all_sessions_for(sub):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not revoke sessions, please retry",
        )

    _clear_auth_cookies(response)
    return MessageResponse(message="Logged out from all devices.")