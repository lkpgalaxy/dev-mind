import os
import smtplib
import ssl
import unittest
from unittest.mock import patch

from auth.mail import SMTPSettings, deliver_reset_email, get_reset_email_sender

RECIPIENT = "registered@example.test"
RESET_URL = "http://127.0.0.1:8000/reset-password?token=example-reset-token"
LOCAL_ENV = {
    "SMTP_HOST": "127.0.0.1",
    "SMTP_PORT": "1025",
    "SMTP_FROM": "dev-mind@example.test",
    "SMTP_SECURITY": "plain",
    "SMTP_TIMEOUT_SECONDS": "3.5",
}
SMTP_CREDENTIALS = {"SMTP_USERNAME": "example-user", "SMTP_PASSWORD": "example-password"}


class SMTPTests(unittest.TestCase):
    def test_local_delivery_uses_configured_mailbox_and_link(self):
        with patch.dict(os.environ, LOCAL_ENV, clear=True), patch("auth.mail.smtplib.SMTP") as smtp:
            deliver_reset_email(get_reset_email_sender(), RECIPIENT, RESET_URL)

        smtp.assert_called_once_with("127.0.0.1", 1025, timeout=3.5)
        connection = smtp.return_value.__enter__.return_value
        connection.starttls.assert_not_called()
        connection.login.assert_not_called()
        connection.send_message.assert_called_once()
        message = connection.send_message.call_args.args[0]
        self.assertEqual(message["From"], LOCAL_ENV["SMTP_FROM"])
        self.assertEqual(message["To"], RECIPIENT)
        self.assertIn(RESET_URL, message.get_content())

    def test_starttls_upgrades_before_authenticating(self):
        env = LOCAL_ENV | SMTP_CREDENTIALS | {"SMTP_SECURITY": "starttls", "SMTP_PORT": "587"}
        with patch.dict(os.environ, env, clear=True), patch("auth.mail.smtplib.SMTP") as smtp:
            deliver_reset_email(get_reset_email_sender(), RECIPIENT, RESET_URL)

        smtp.assert_called_once_with("127.0.0.1", 587, timeout=3.5)
        connection = smtp.return_value.__enter__.return_value
        self.assertEqual(
            [call[0] for call in connection.method_calls], ["starttls", "login", "send_message"]
        )
        context = connection.starttls.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        connection.login.assert_called_once_with("example-user", "example-password")

    def test_implicit_tls_uses_certificate_verification(self):
        env = LOCAL_ENV | {"SMTP_SECURITY": "tls", "SMTP_PORT": "465"}
        with patch.dict(os.environ, env, clear=True), patch("auth.mail.smtplib.SMTP_SSL") as smtp:
            deliver_reset_email(get_reset_email_sender(), RECIPIENT, RESET_URL)

        self.assertEqual(smtp.call_args.args, ("127.0.0.1", 465))
        self.assertEqual(smtp.call_args.kwargs["timeout"], 3.5)
        context = smtp.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        smtp.return_value.__enter__.return_value.starttls.assert_not_called()

    def test_invalid_settings_never_connect(self):
        for overrides in (
            {"SMTP_PORT": "65536"},
            {"SMTP_SECURITY": "broken"},
            {"SMTP_HOST": "smtp.example.test", "SMTP_PORT": "25"},
            {"SMTP_HOST": "192.0.2.25", "SMTP_PORT": "25"},
            {"SMTP_TIMEOUT_SECONDS": "nan"},
            {"SMTP_TIMEOUT_SECONDS": "0"},
            {"SMTP_USERNAME": "example-user"},
            SMTP_CREDENTIALS,
        ):
            with self.subTest(overrides=overrides):
                with (
                    patch.dict(os.environ, LOCAL_ENV | overrides, clear=True),
                    patch("auth.mail.smtplib.SMTP") as smtp,
                    self.assertLogs("auth.mail", level="WARNING") as log,
                ):
                    deliver_reset_email(get_reset_email_sender(), RECIPIENT, RESET_URL)
                smtp.assert_not_called()
                self.assertEqual(
                    log.output, ["WARNING:auth.mail:Password reset email delivery failed"]
                )

    def test_failure_diagnostics_exclude_server_reply_and_credentials(self):
        env = LOCAL_ENV | SMTP_CREDENTIALS | {"SMTP_SECURITY": "starttls"}
        reply = f"{RECIPIENT} {RESET_URL} {SMTP_CREDENTIALS['SMTP_PASSWORD']}".encode()
        with (
            patch.dict(os.environ, env, clear=True),
            patch("auth.mail.smtplib.SMTP") as smtp,
            self.assertLogs("auth.mail", level="WARNING") as log,
        ):
            connection = smtp.return_value.__enter__.return_value
            connection.send_message.side_effect = smtplib.SMTPDataError(554, reply)
            deliver_reset_email(get_reset_email_sender(), RECIPIENT, RESET_URL)
            settings_repr = repr(SMTPSettings.from_env())

        self.assertEqual(log.output, ["WARNING:auth.mail:Password reset email delivery failed"])
        for credential in SMTP_CREDENTIALS.values():
            self.assertNotIn(credential, settings_repr)

    def test_injected_sender_runs_without_smtp_settings(self):
        delivered = []

        def fake_sender(recipient: str, reset_url: str) -> None:
            delivered.append((recipient, reset_url))

        with patch.dict(os.environ, {}, clear=True):
            deliver_reset_email(fake_sender, RECIPIENT, RESET_URL)

        self.assertEqual(delivered, [(RECIPIENT, RESET_URL)])
