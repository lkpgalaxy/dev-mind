import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Annotated
from urllib.parse import urlencode, urlsplit

from fastapi import Depends, HTTPException


@dataclass(frozen=True)
class LimitPolicy:
    email_limit: int
    source_limit: int
    window_seconds: int


@dataclass(frozen=True)
class AuthSettings:
    database_url: str = field(repr=False)
    csrf_secret: bytes = field(repr=False)
    cookie_secure: bool = True
    csrf_ttl_seconds: int = 1800
    session_ttl_seconds: int = 86400
    sign_in_limit: LimitPolicy = LimitPolicy(5, 30, 900)
    public_app_url: str | None = None
    reset_token_ttl_seconds: int = 1800
    recovery_limit: LimitPolicy = LimitPolicy(3, 10, 900)


_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def reset_link(public_app_url: str | None, token: str) -> str:
    if not public_app_url or any(
        char.isspace() or ord(char) < 32 or char in "\\?#" for char in public_app_url
    ):
        raise ValueError("Configure an absolute public app origin")
    url = urlsplit(public_app_url)
    host = url.hostname
    if (
        url.scheme not in {"http", "https"}
        or not host
        or url.username is not None
        or url.path not in {"", "/"}
        or url.netloc.endswith(":")
        or url.port == 0
    ):
        raise ValueError("Configure an absolute public app origin")
    try:
        ip_address(host)
    except ValueError:
        if not all(_HOST_LABEL.fullmatch(label) for label in host.rstrip(".").split(".")):
            raise ValueError("Configure a valid public app host") from None
    if url.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Use HTTPS for the public app origin")
    authority = f"[{host}]" if ":" in host else host
    if url.port is not None:
        authority += f":{url.port}"
    if authority != url.netloc.lower():
        raise ValueError("Configure a valid public app authority")
    return f"{url.scheme}://{authority}/reset-password?{urlencode({'token': token})}"


def _positive_int(name: str, default: int) -> int:
    value = int(os.getenv(name, str(default)))
    if not 0 < value <= 2_147_483_647:
        raise ValueError(f"{name} must be a positive 32-bit integer")
    return value


def get_settings() -> AuthSettings:
    database_url = os.getenv("DATABASE_URL")
    csrf_secret = os.getenv("AUTH_CSRF_SECRET", "").encode()
    secure = os.getenv("AUTH_COOKIE_SECURE", "true").lower()
    try:
        if not database_url or len(csrf_secret) < 32 or secure not in {"true", "false"}:
            raise ValueError("Missing or invalid authentication settings")
        return AuthSettings(
            database_url=database_url,
            csrf_secret=csrf_secret,
            cookie_secure=secure == "true",
            csrf_ttl_seconds=_positive_int("AUTH_CSRF_TTL_SECONDS", 1800),
            session_ttl_seconds=_positive_int("AUTH_SESSION_TTL_SECONDS", 86400),
            sign_in_limit=LimitPolicy(
                _positive_int("AUTH_SIGN_IN_EMAIL_LIMIT", 5),
                _positive_int("AUTH_SIGN_IN_SOURCE_LIMIT", 30),
                _positive_int("AUTH_SIGN_IN_WINDOW_SECONDS", 900),
            ),
        )
    except ValueError:
        raise HTTPException(
            status_code=503,
            detail="Authentication is unavailable",
            headers={"Cache-Control": "no-store"},
        ) from None


def get_recovery_settings(
    settings: Annotated[AuthSettings, Depends(get_settings)],
) -> AuthSettings:
    try:
        return replace(
            settings,
            public_app_url=os.getenv("PUBLIC_APP_URL", settings.public_app_url),
            reset_token_ttl_seconds=_positive_int(
                "AUTH_RESET_TOKEN_TTL_SECONDS", settings.reset_token_ttl_seconds
            ),
            recovery_limit=LimitPolicy(
                _positive_int("AUTH_RECOVERY_EMAIL_LIMIT", settings.recovery_limit.email_limit),
                _positive_int("AUTH_RECOVERY_SOURCE_LIMIT", settings.recovery_limit.source_limit),
                _positive_int("AUTH_RECOVERY_WINDOW_SECONDS", settings.recovery_limit.window_seconds),
            ),
        )
    except ValueError:
        raise HTTPException(
            status_code=503,
            detail="Password recovery is unavailable",
            headers={"Cache-Control": "no-store"},
        ) from None


def utc_now() -> datetime:
    return datetime.now(UTC)


def get_clock() -> Callable[[], datetime]:
    return utc_now
