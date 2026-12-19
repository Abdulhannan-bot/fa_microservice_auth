from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from core.security import get_password_hash
from repositories import otp_repository as otps
from repositories import user_repository as users
from schemas.common import MessageResponse
from schemas.password import ForgotPasswordRequest, ResetPasswordRequest
from services.auth_service import revoke_all_sessions_for
from services import otp_service
from services.auth_service import revoke_all_sessions_for
from services.otp_service import PURPOSE_AUTH, PURPOSE_PASSWORD_RESET

FORGOT_MESSAGE = "If this account exists, a password reset code has been sent."
RESET_MESSAGE = "Password updated. Please log in with your new password."


def forgot_password(db: Session, payload: ForgotPasswordRequest) -> MessageResponse:
    # Same answer whether or not the account exists (no enumeration).
    user = users.get_user_email(db, payload.email)
    if user is not None and not otp_service.cooldown_active(db, user.id, PURPOSE_PASSWORD_RESET):
        otp_service.issue(db, user.id, payload.email, PURPOSE_PASSWORD_RESET)
    return MessageResponse(message=FORGOT_MESSAGE)


def reset_password(db: Session, payload: ResetPasswordRequest) -> MessageResponse:
    # Hash first: equalises timing for unknown emails, keeps CPU work outside the transaction.
    new_hash = get_password_hash(payload.new_password)

    user = users.get_user_email(db, payload.email)
    otp = otp_service.check(db, user, PURPOSE_PASSWORD_RESET, payload.otp)
    if otp is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired code",
        )

    # Revoke sessions BEFORE changing the password. If Redis is down we fail closed:
    # nothing is committed and the OTP stays valid, so the user can simply retry.
    if not revoke_all_sessions_for(user.email):
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not complete the reset, please retry",
        )

    user.password_hash = new_hash
    user.is_verified = True  # the OTP proves control of the mailbox
    otps.delete(db, otp)  # single-use

    pending_login = otps.get(db, user.id, PURPOSE_AUTH)  # drop any stale login code
    if pending_login is not None:
        otps.delete(db, pending_login)

    db.commit()
    return MessageResponse(message=RESET_MESSAGE)