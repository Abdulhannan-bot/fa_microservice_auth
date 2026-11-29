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
    logout_all_sessions
)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
        "/register",
        response_model=MessageResponse,
        status_code=status.HTTP_201_CREATED,
        summary="Register a new user and email an OTP",
        responses={400: {"model": ErrorResponse, "description": "User already exists"}},
)
def register(payload: RegisterRequest) -> MessageResponse:
    return register_user(payload)


@router.post(
    "/login",
    response_model=MessageResponse,
    summary="Check credentials and email an OTP",
    responses={401: {"model": ErrorResponse, "description": "Invalid credentials"}},
)
def login(payload: LoginRequest) -> MessageResponse:
    return login_user(payload)


@router.post(
    "/verify-otp",
    response_model=MessageResponse,
    summary="Verify the OTP and start a session",
    description="On success, sets httpOnly `access_token` and `refresh_token` cookies. "
    "No token is returned in the body.",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid or expired OTP"},
        404: {"model": ErrorResponse, "description": "User not found"},
    },
)
def verify_otp_route(payload: VerifyOTPRequest, response: Response) -> MessageResponse:
    return verify_otp(payload, response)


@router.post(
    "/resend-otp",
    response_model=MessageResponse,
    summary="Resend the OTP (rate limited by a cooldown)",
    responses={
        404: {"model": ErrorResponse, "description": "User not found"},
        429: {"model": ErrorResponse, "description": "Resend cooldown active"},
    },
)
@router.post("/resend-otp", response_model=MessageResponse)
def resend_otp_route(payload: ResendOTPRequest) -> MessageResponse:
    return resend_otp(payload)


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="End the session",
    description="Revokes the access and refresh tokens and clears both cookies. "
    "Idempotent: always returns 200.",
)
@router.post("/logout", response_model=MessageResponse)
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