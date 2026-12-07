from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from core.rate_limit import limit_forgot_password, limit_reset_password
from db.session import get_db
from schemas.common import ErrorResponse, MessageResponse
from schemas.password import ForgotPasswordRequest, ResetPasswordRequest
from services.password_service import forgot_password, reset_password

router = APIRouter(prefix="/auth", tags=["password"])


@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Email a password reset code",
    description="Always answers 202 with the same message, whether or not the account exists.",
)
def forgot_password_route(
    payload: ForgotPasswordRequest, request: Request, db: Session = Depends(get_db)
) -> MessageResponse:
    limit_forgot_password(request, payload.email)
    return forgot_password(db, payload)


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    summary="Set a new password using the emailed code",
    description="Single-use code, limited attempts. On success every existing session "
    "is revoked; log in again afterwards.",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid or expired code"},
        503: {"model": ErrorResponse, "description": "Revocation store unavailable, retry"},
    },
)
def reset_password_route(
    payload: ResetPasswordRequest, request: Request, db: Session = Depends(get_db)
) -> MessageResponse:
    limit_reset_password(request, payload.email)
    return reset_password(db, payload)