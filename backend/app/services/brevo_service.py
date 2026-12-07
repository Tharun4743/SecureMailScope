"""Brevo Transactional Email Service (REST API v3) for 6-digit OTP & password reset."""

import html
import logging
from typing import Dict

import httpx

from app.config import get_settings

logger = logging.getLogger(__name__)


class BrevoService:
    """Dispatches transactional security emails via Brevo REST API v3."""

    BREVO_URL = "https://api.brevo.com/v3/smtp/email"

    def __init__(self) -> None:
        self.settings = get_settings()

    def is_configured(self) -> bool:
        key = (self.settings.brevo_api_key or "").strip()
        return bool(key and not key.startswith("your_brevo_api_key"))

    def send_email(self, to_email: str, to_name: str, subject: str, html_content: str) -> Dict[str, object]:
        if not self.is_configured():
            logger.info("Brevo API key not configured; email to %s skipped.", to_email)
            return {"delivered": False, "channel": "unconfigured"}

        payload = {
            "sender": {
                "name": self.settings.brevo_sender_name,
                "email": self.settings.brevo_sender_email,
            },
            "to": [{"email": to_email, "name": to_name}],
            "subject": subject,
            "htmlContent": html_content,
        }
        headers = {
            "accept": "application/json",
            "api-key": self.settings.brevo_api_key,
            "content-type": "application/json",
        }
        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.post(self.BREVO_URL, json=payload, headers=headers)
                resp.raise_for_status()
            return {"delivered": True, "channel": "brevo"}
        except Exception as exc:
            logger.error("Brevo dispatch error: %s", exc)
            return {"delivered": False, "channel": "brevo_error", "error": str(exc)}

    def send_otp(self, to_email: str, to_name: str, otp_code: str) -> Dict[str, object]:
        safe_name = html.escape(to_name)
        safe_otp = html.escape(otp_code)
        html_body = (
            f"<h2>SecureMailScope Verification Code</h2>"
            f"<p>Hello {safe_name},</p>"
            f"<p>Your 6-digit verification code is: <strong style='font-size:20px'>{safe_otp}</strong></p>"
            f"<p>This code expires in 10 minutes.</p>"
        )
        return self.send_email(to_email, to_name, "SecureMailScope Verification OTP", html_body)

    def send_password_reset(self, to_email: str, to_name: str, reset_url: str) -> Dict[str, object]:
        safe_name = html.escape(to_name)
        safe_url = html.escape(reset_url, quote=True)
        html_body = (
            f"<h2>SecureMailScope Password Reset</h2>"
            f"<p>Hello {safe_name},</p>"
            f"<p>Use the link below to reset your password (valid for 30 minutes):</p>"
            f"<p><a href='{safe_url}'>{safe_url}</a></p>"
        )
        return self.send_email(to_email, to_name, "SecureMailScope Password Reset Request", html_body)
