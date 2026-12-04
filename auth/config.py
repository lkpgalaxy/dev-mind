import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from fastapi import HTTPException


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


def utc_now() -> datetime:
    return datetime.now(UTC)


def get_clock() -> Callable[[], datetime]:
    return utc_now
