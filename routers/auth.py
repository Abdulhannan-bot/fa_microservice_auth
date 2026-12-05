from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session
from core.rate_limit import (
    limit_login,
    limit_otp_resend,
    limit_otp_verify,
    limit_register,
)
from db.session import get_db
from schemas.auth import (
    ErrorResponse,
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    ResendOTPRequest,
    VerifyOTPRequest,
)
from services.auth_services import (
    login_user,
    logout_all_sessions,
    logout_user,
    refresh_session,
    register_user,
    resend_otp,
    verify_otp,
)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Start registration",
)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> MessageResponse:
    limit_register(request)
    return register_user(db, payload)


@router.post(
    "/login",
    response_model=MessageResponse,
    summary="Check credentials and email an OTP",
    responses={401: {"model": ErrorResponse, "description": "Invalid credentials"}},
)
def login(
    payload: LoginRequest, request: Request, db: Session = Depends(get_db)
) -> MessageResponse:
    limit_login(request, payload.email)
    return login_user(db, payload)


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


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="End the session",
    description="Revokes the access and refresh tokens and clears both cookies. "
    "Idempotent: always returns 200.",
)
def logout_route(request: Request, response: Response) -> MessageResponse:
    return logout_user(
        request.cookies.get("access_token"),
        request.cookies.get("refresh_token"),
        response,
    )


@router.post(
    "/logout-all",
    response_model=MessageResponse,
    summary="End every session for this user, on all devices",
    description="Requires a valid access or refresh token cookie. Invalidates all tokens "
    "issued to this user up to now, then clears this device's cookies.",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        503: {"model": ErrorResponse, "description": "Revocation store unavailable"},
    },
)
def logout_all_route(request: Request, response: Response) -> MessageResponse:
    return logout_all_sessions(
        request.cookies.get("access_token"),
        request.cookies.get("refresh_token"),
        response,
    )


@router.post(
    "/refresh",
    response_model=MessageResponse,
    summary="Get a new access token using the refresh cookie",
    description="Sets a new `access_token` cookie. The refresh token is not replaced, so "
    "concurrent calls are safe.",
    responses={
        401: {"model": ErrorResponse, "description": "Refresh token invalid, expired or revoked"}
    },
)
def refresh_route(
    request: Request, response: Response, db: Session = Depends(get_db)
) -> MessageResponse:
    return refresh_session(db, request.cookies.get("refresh_token"), response)