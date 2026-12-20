import smtplib
import ssl
from email.message import EmailMessage

from core.config import get_settings

settings = get_settings()

SMTP_TIMEOUT_SECONDS = 10 # Should be way below celery soft time limit

def send_email(
        to: str,
        subject: str,
        text_body: str,
        html_body: str | None = None
) -> None:
    smtp = settings.smtp
    if smtp is None or not smtp.FROM_EMAIL:
        raise RuntimeError("SMTP is not configured (SMTP__HOST / SMTP__FROM_EMAIL)")

    msg = EmailMessage()
    msg["From"] = settings.FROM_EMAIL
    msg["to"] = to
    msg["subject"] = subject
    msg.set_content(text_body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    with smtplib.SMTP(smtp.HOST, smtp.PORT, tiemout=SMTP_TIMEOUT_SECONDS) as client:
        if smtp.STARTTTLS:
            client.starttls(context=ssl.create_default_context())
        if smtp.USERNAME and smtp.PASSWORD:
            client.login(smtp.USERNAME, smtp.PASSWORD.get_secret_value())
        client.send_message(msg)



