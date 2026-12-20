import logging
import smtplib

from infrastructure.email.smtp import send_email
from infrastructure.email.templates import render_otp_email
from infrastructure.messaging.celery_app import celery

logger = logging.getLogger(__name__)

@celery.task(
    name="auth.send_otp_email",
    bind=True,
    autoretry_for=(smtplib.SMTPException, OSError),
    dont_autoretry_for=(  # permanent: retrying only wastes time
        smtplib.SMTPRecipientsRefused,
        smtplib.SMTPAuthenticationError,
    ),
    retry_backoff=True,
    retry_backoff_max=300,
    retry_jitter=True,
    max_retries=5,
)
def send_otp_email(self, email: str, code: str, purpose: str, ttl_seconds: int) -> None:
    subject, text_body, html_body = render_otp_email(purpose, code, ttl_seconds // 60)
    send_email(email, subject, text_body, html_body)
    # Never log the code or the address.
    logger.info("OTP email sent purpose=%s task_id=%s", purpose, self.request.id)

    