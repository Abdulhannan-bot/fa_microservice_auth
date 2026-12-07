from typing import Annotated

from pydantic import BaseModel, EmailStr, Field, StringConstraints, field_validator

from core.constants import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH

NewPassword = Annotated[str, Field(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH)]
OTPValue = Annotated[str, StringConstraints(pattern=r"^\d{6}$")]


class EmailModel(BaseModel):
    """Base for every request that carries an email: trimmed and lower-cased."""

    email: EmailStr

    @field_validator("email", mode="before")
    @classmethod
    def _normalize_email(cls, value):
        return value.strip().lower() if isinstance(value, str) else value


class MessageResponse(BaseModel):
    message: str


class ErrorResponse(BaseModel):
    detail: str