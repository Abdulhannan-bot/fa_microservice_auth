from typing import Annotated
from pydantic import BaseModel, EmailStr, Field, StringConstraints, field_validator
from core.constants import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH

NewPassword = Annotated[str, Field(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH)]
OTPCode = Annotated[str, StringConstraints(pattern=r"^\d{6}$")]

class _EmailModel(BaseModel):
    email: EmailStr

    @field_validator("email", model="before")
    @classmethod
    def _mormalize_email(cls, value):
        return value.strip().lower() if isinstance(value, str) else value
    

class RegisterRequest(_EmailModel):
    password: NewPassword


class LoginRequest(_EmailModel):
    password: str = Field(max_length=MAX_PASSWORD_LENGTH)


class VerifyOTPRequest(_EmailModel):
    otp: OTPCode


class ResendOTPRequest(_EmailModel):
    pass


class MessageResponse(BaseModel):
    message: str


class ErrorResponse(BaseModel):
    detail: str