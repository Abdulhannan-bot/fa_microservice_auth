from schemas.common import EmailModel, NewPassword, OTPValue


class ForgotPasswordRequest(EmailModel):
    """Email only."""


class ResetPasswordRequest(EmailModel):
    otp: OTPValue
    new_password: NewPassword