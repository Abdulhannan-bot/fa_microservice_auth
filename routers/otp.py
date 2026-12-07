from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from core.rate_limit import limit_otp_resend, limit_otp_verify
from db.session import get_db
from schemas.common import ErrorResponse, MessageResponse
from schemas.otp import ResendOTPRequest, VerifyOTPRequest
from services.auth_service import resend_otp, verify_otp

router = APIRouter(prefix="/auth", tags=["otp"])


@router.post(
    "/verify-otp",
    response_model=MessageResponse,
    summary="Verify the OTP and start a session",
    description="On success, sets httpOnly `access_token` and `refresh_token` cookies.",
    responses={400: {"model": ErrorResponse, "description": "Invalid or expired OTP"}},
)
def verify_otp_route(
    payload: VerifyOTPRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> MessageResponse:
    limit_otp_verify(request, payload.email)
    return verify_otp(db, payload, response)


@router.post(
    "/resend-otp",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Request a new OTP",
)
def resend_otp_route(
    payload: ResendOTPRequest, request: Request, db: Session = Depends(get_db)
) -> MessageResponse:
    limit_otp_resend(request, payload.email)
    return resend_otp(db, payload)