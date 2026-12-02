from fastapi import APIRouter, Request, Response, status

from schemas.auth import (
    LoginRequest,
    RegisterRequest,
    ResendOTPRequest,
    MessageResponse,
    ErrorResponse,
    VerifyOTPRequest,
)
from services.auth_services import (
    login_user,
    register_user,
    resend_otp,
    verify_otp,
    logout_user,
    logout_all_sessions,
    refresh_session
)

from core.rate_limit import (
    limit_register,
    limit_login,
    limit_otp_verify,
    limit_otp_resend
)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Start registration",
)
def register(payload: RegisterRequest, request: Request) -> MessageResponse:
    limit_register(request)
    return register_user(payload)


@router.post(
    "/login",
    response_model=MessageResponse,
    summary="Check credentials and email an OTP",
    responses={401: {"model": ErrorResponse, "description": "Invalid credentials"}},
)
def login(payload: LoginRequest, request: Request) -> MessageResponse:
    limit_login(request)
    return login_user(payload)


@router.post(
    "/verify-otp",
    response_model=MessageResponse,
    summary="Verify the OTP and start a session",
    description="On success, sets httpOnly `access_token` and `refresh_token` cookies.",
    responses={400: {"model": ErrorResponse, "description": "Invalid or expired OTP"}},
)
def verify_otp_route(payload: VerifyOTPRequest, request: Request, response: Response) -> MessageResponse:
    limit_otp_verify(request)
    return verify_otp(payload, response)


@router.post(
    "/resend-otp",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Request a new OTP",
)
def resend_otp_route(payload: ResendOTPRequest, request: Request) -> MessageResponse:
    limit_otp_resend(request)
    return resend_otp(payload)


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
    responses={401: {"model": ErrorResponse, "description": "Refresh token invalid, expired or revoked"}},
)
def refresh_route(request: Request, response: Response) -> MessageResponse:
    return refresh_session(request.cookies.get("refresh_token"), response)