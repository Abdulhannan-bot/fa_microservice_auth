from schemas.common import EmailModel, OTPValue


class VerifyOTPRequest(EmailModel):
    otp: OTPValue


class ResendOTPRequest(EmailModel):
    """Email only."""