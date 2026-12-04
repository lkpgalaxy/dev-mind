import logging
import math
import os
import smtplib
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from email.message import EmailMessage
from ipaddress import ip_address

ResetEmailSender = Callable[[str, str], None]
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SMTPSettings:
    host: str
    port: int
    from_address: str
    security: str
    timeout: float
    username: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)

    @classmethod
    def from_env(cls) -> "SMTPSettings":
        host = os.getenv("SMTP_HOST", "").strip()
        from_address = os.getenv("SMTP_FROM", "").strip()
        security = os.getenv("SMTP_SECURITY", "starttls").lower()
        username = os.getenv("SMTP_USERNAME") or None
        password = os.getenv("SMTP_PASSWORD") or None
        try:
            port = int(os.environ["SMTP_PORT"])
            timeout = float(os.getenv("SMTP_TIMEOUT_SECONDS", "5"))
        except (KeyError, ValueError):
            raise ValueError("Invalid SMTP port or timeout") from None

        if not host or not from_address or not 1 <= port <= 65535:
            raise ValueError("Missing or invalid SMTP host, port, or sender")
        if security not in {"plain", "starttls", "tls"}:
            raise ValueError("Invalid SMTP security mode")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("SMTP timeout must be positive and finite")
        if (username is None) != (password is None):
            raise ValueError("SMTP username and password must be set together")
        if security == "plain":
            try:
                loopback = ip_address(host).is_loopback
            except ValueError:
                loopback = False
            if not loopback:
                raise ValueError("Plain SMTP requires a numeric loopback host")
            if username is not None:
                raise ValueError("SMTP authentication requires TLS")

        return cls(host, port, from_address, security, timeout, username, password)


def send_reset_email(recipient: str, reset_url: str) -> None:
    settings = SMTPSettings.from_env()
    message = EmailMessage()
    message["From"] = settings.from_address
    message["To"] = recipient
    message["Subject"] = "Reset your Dev Mind password"
    message.set_content(
        "Use this link to reset your Dev Mind password:\n\n"
        f"{reset_url}\n\n"
        "If you didn't request a password reset, you can ignore this message.\n"
    )

    if settings.security == "tls":
        connection = smtplib.SMTP_SSL(
            settings.host,
            settings.port,
            timeout=settings.timeout,
            context=ssl.create_default_context(),
        )
    else:
        connection = smtplib.SMTP(settings.host, settings.port, timeout=settings.timeout)

    with connection as smtp:
        if settings.security == "starttls":
            smtp.starttls(context=ssl.create_default_context())
        if settings.username is not None and settings.password is not None:
            smtp.login(settings.username, settings.password)
        smtp.send_message(message)


def get_reset_email_sender() -> ResetEmailSender:
    return send_reset_email


def deliver_reset_email(sender: ResetEmailSender, recipient: str, reset_url: str) -> None:
    try:
        sender(recipient, reset_url)
    except Exception:
        # Server replies and injected sender exceptions can contain the link or credentials.
        logger.warning("Password reset email delivery failed")
