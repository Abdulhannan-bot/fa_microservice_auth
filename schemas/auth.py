from pydantic import Field

from core.constants import MAX_PASSWORD_LENGTH
from schemas.common import EmailModel, NewPassword


class RegisterRequest(EmailModel):
    password: NewPassword


class LoginRequest(EmailModel):
    # No min length on login (the policy may change); max length bounds hashing cost.
    password: str = Field(max_length=MAX_PASSWORD_LENGTH)