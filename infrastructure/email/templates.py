_SUBJECTS = {
    "auth": "Your verification code",
    "password_reset": "Your password reset code"
}

_INTROS = {
    "auth": "Use this code to finish signing in",
    "password_reset": "Use this code to reset your password"
}


def render_otp_email(purpose: str, code: str, ttl_minutes: int) -> tuple[str, str, str]:
    """Returns (subject, text_body, html_body). `code` is always 6 digits (see OTPValue)."""
    subject = _SUBJECTS.get(purpose, "Your verification code")
    intro = _INTROS.get(purpose, "Use this code to continue")
    footer = f"It expires in {ttl_minutes} minutes. If you didn't request it, ignore this email."

    text = f"{intro}:\n\n    {code}\n\n{footer}\n"
    html = (
        f"<p>{intro}:</p>"
        f'<p style="font-size:24px;letter-spacing:4px"><strong>{code}</strong></p>'
        f"<p>{footer}</p>"
    )
    return subject, text, html