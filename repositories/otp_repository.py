from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from db.models import OTPCode

def get(db: Session, user_id: int, purpose: str, *, for_update: bool = False) -> OTPCode | None:
    stmt = select(OTPCode).where(OTPCode.user_id == user_id, OTPCode.purpose == purpose)
    if for_update:
        stmt = stmt.with_for_update()
    return db.scalar(stmt)

def upsert(
        db: Session,
        *,
        user_id: int,
        purpose: str,
        code_hash: str,
        expires_at: datetime,
        now: datetime
) -> OTPCode:
    """Insert, or overwrite the user's existing OTP and reset its attempt counter."""
    otp = get(db, user_id, purpose)
    if otp is None:
        otp = OTPCode(
            user_id=user_id,
            purpose=purpose,
            code_hash=code_hash,
            expires_at=expires_at,
            last_sent_at=now,
            attempts=0
        )
        db.add(otp)
    else:
        otp.code_hash = code_hash
        otp.expires_at = expires_at
        otp.last_sent_at = now
        otp.attempts = 0

    return otp

def delete(db: Session, otp: OTPCode) -> None:
    db.delete(otp) 