import hashlib
import math
from dataclasses import dataclass

from fastapi import HTTPException, Request, status

from infrastructure.redis.token_bucket import consume_token_bucket


@dataclass(frozen=True)
class Policy:
    name: str
    capacity: int
    refill_per_second: float
    fail_open: bool


LOGIN_IP_EMAIL = Policy("login:ip_email", 5, 5 / 900, fail_open=True)
LOGIN_EMAIL = Policy("login:email", 20, 20 / 3600, fail_open=True)
LOGIN_IP = Policy("login:ip", 30, 30 / 600, fail_open=True)
REGISTER_IP = Policy("register:ip", 5, 5 / 3600, fail_open=False)
OTP_VERIFY_EMAIL = Policy("otp_verify:email", 5, 5 / 900, fail_open=False)
OTP_RESEND_EMAIL = Policy("otp_resend:email", 3, 3 / 3600, fail_open=False)
OTP_RESEND_IP = Policy("otp_resend:ip", 10, 10 / 3600, fail_open=False)
FORGOT_IP = Policy("forgot:ip", 10, 10 / 3600, fail_open=False)
FORGOT_EMAIL = Policy("forgot:email", 3, 3 / 3600, fail_open=False)
RESET_IP = Policy("reset:ip", 20, 20 / 3600, fail_open=False)
RESET_EMAIL = Policy("reset:email", 5, 5 / 900, fail_open=False)



def _h(value: str) -> str:
    # hashed so emails (PII) never appear in Redis keys
    return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()[:32]


def client_ip(request: Request) -> str:
    # Behind a proxy, run uvicorn with --proxy-headers --forwarded-allow-ips=<proxy>
    return request.client.host if request.client else "unknown"


def enforce(policy: Policy, subject: str) -> None:
    allowed, tokens = consume_token_bucket(
        key=f"rl:{policy.name}:{subject}",
        capacity=policy.capacity,
        refill_per_second=policy.refill_per_second,
        fail_open=policy.fail_open,
    )
    if not allowed:
        retry_after = max(1, math.ceil((1 - tokens) / policy.refill_per_second))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Please try again later.",
            headers={"Retry-After": str(min(retry_after, 3600))},
        )


def limit_login(request: Request, email: str) -> None:
    ip = client_ip(request)
    enforce(LOGIN_IP, ip)
    enforce(LOGIN_IP_EMAIL, f"{ip}:{_h(email)}")
    enforce(LOGIN_EMAIL, _h(email))


def limit_register(request: Request) -> None:
    enforce(REGISTER_IP, client_ip(request))


def limit_otp_verify(request: Request, email: str) -> None:
    enforce(OTP_VERIFY_EMAIL, _h(email))


def limit_otp_resend(request: Request, email: str) -> None:
    enforce(OTP_RESEND_IP, client_ip(request))
    enforce(OTP_RESEND_EMAIL, _h(email))

def limit_forgot_password(request: Request, email: str) -> None:
    enforce(FORGOT_IP, client_ip(request))
    enforce(FORGOT_EMAIL, _h(email))


def limit_reset_password(request: Request, email: str) -> None:
    enforce(RESET_IP, client_ip(request))
    enforce(RESET_EMAIL, _h(email))