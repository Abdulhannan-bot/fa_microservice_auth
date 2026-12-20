import hashlib
import hmac
import logging
import secrets
from datetime import timedelta

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from kombu.exceptions import KombuError

from core.config import get_settings
from db.models import OTPCode, User, utcnow
from repositories import otp_repository as otps
from infrastructure.messaging.tasks import send_otp_email

settings = get_settings()
logger = logging.getLogger(__name__)

PURPOSE_AUTH = "auth"
PURPOSE_PASSWORD_RESET = "password_reset"

OTP_TTL_SECONDS = 300
RESEND_COOLDOWN_SECONDS = 45
MAX_ATTEMPTS = 5


def _generate() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _hash(purpose: str, user_id: int, code: str) -> str:
    """HMAC with a server-side pepper, bound to purpose and user."""
    return hmac.new(
        settings.OTP_PEPPER.get_secret_value().encode(),
        f"{purpose}:{user_id}:{code}".encode(),
        hashlib.sha256,
    ).hexdigest()


def _send(email: str, code: str, purpose: str) -> None:
    """Enqueue the email. Must only be called after the DB commit succeeded."""
    if settings.DEBUG:
        logger.debug("OTP[%s] for %s: %s", purpose, email, code)  # local dev only
    try:
        send_otp_email.apply_async(
            args=(email, code, purpose, OTP_TTL_SECONDS),
            # Redact the code/email from worker logs, Flower and error trackers.
            argsrepr=f"(<redacted>, <redacted>, {purpose!r}, {OTP_TTL_SECONDS})",
            expires=OTP_TTL_SECONDS,  # never deliver a dead code
        )
    except (KombuError, OSError):
        # Broker down. The row is committed and the user can resend, so don't 500
        # (that would also leak whether the account exists).
        logger.exception("Failed to enqueue OTP email purpose=%s", purpose)


def cooldown_active(db: Session, user_id: int, purpose: str) -> bool:
    otp = otps.get(db, user_id, purpose)
    if otp is None:
        return False
    return (utcnow() - otp.last_sent_at).total_seconds() < RESEND_COOLDOWN_SECONDS


def issue(db: Session, user_id: int, email: str, purpose: str) -> None:
    now = utcnow()
    code = _generate()
    try:
        otps.upsert(
            db,
            user_id=user_id,
            purpose=purpose,
            code_hash=_hash(purpose, user_id, code),
            expires_at=now + timedelta(seconds=OTP_TTL_SECONDS),
            now=now,
        )
        db.commit()
    except IntegrityError:
        # A concurrent request inserted the row first; its code stays valid.
        db.rollback()
        logger.info("Concurrent OTP issue for user %s; keeping existing code", user_id)
        return
    _send(email, code, purpose)  # only after the commit succeeded


def check(db: Session, user: User | None, purpose: str, code: str) -> OTPCode | None:
    """
    Validate a submitted code.

    Success: returns the matching OTP row, still row-locked and uncommitted. The
    caller deletes it (single-use) and commits together with its own changes.
    Failure: persists the attempt bookkeeping (increment or deletion) and returns None.
    """
    candidate = _hash(purpose, user.id if user else 0, code)
    # The row lock serialises concurrent guesses so the attempt counter can't be bypassed.
    otp = otps.get(db, user.id, purpose, for_update=True) if user else None

    if otp is not None:
        if otp.expires_at < utcnow() or otp.attempts >= MAX_ATTEMPTS:
            otps.delete(db, otp)  # dead OTP: the user must request a new one
            otp = None
        elif not hmac.compare_digest(otp.code_hash, candidate):
            otp.attempts += 1
            otp = None

    if otp is None:
        db.commit()
    return otp