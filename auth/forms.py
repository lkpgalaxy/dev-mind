import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from python_multipart.exceptions import MultipartParseError
from starlette.datastructures import FormData
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import Response
from starlette.templating import Jinja2Templates

from .config import AuthSettings

templates = Jinja2Templates(directory=Path(__file__).with_name("templates"))
_RANDOM_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
_CSRF_TOKEN = re.compile(r"([0-9]{1,12})\.([0-9a-f]{64})")
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_CSRF_COOKIE = "dev_mind_csrf"


@dataclass(frozen=True)
class FormField:
    name: str
    label: str
    autocomplete: str
    type: str = "text"
    inputmode: str | None = None
    hint: str | None = None


@dataclass(frozen=True)
class FormPage:
    purpose: str
    action: str
    title: str
    submit: str
    fields: tuple[FormField, ...]
    link_url: str
    link_label: str
    additional_links: tuple[tuple[str, str], ...] = ()


def new_token() -> str:
    return secrets.token_urlsafe(32)


def is_random_token(value: str) -> bool:
    return _RANDOM_TOKEN.fullmatch(value) is not None


def _use_secure_cookie(request: Request, settings: AuthSettings) -> bool:
    return (
        settings.cookie_secure
        or request.url.scheme == "https"
        or request.url.hostname not in _LOOPBACK_HOSTS
    )


def browser_cookie_name(
    request: Request, settings: AuthSettings, base_name: str
) -> str:
    return "__Host-" + base_name if _use_secure_cookie(request, settings) else base_name


def set_browser_cookie(
    request: Request,
    settings: AuthSettings,
    response: Response,
    base_name: str,
    value: str,
    *,
    max_age: int | None = None,
) -> None:
    response.set_cookie(
        browser_cookie_name(request, settings, base_name),
        value,
        max_age=max_age,
        path="/",
        secure=_use_secure_cookie(request, settings),
        httponly=True,
        samesite="lax",
    )


def expire_browser_cookie(
    request: Request, settings: AuthSettings, response: Response, base_name: str,
) -> None:
    response.delete_cookie(
        browser_cookie_name(request, settings, base_name),
        path="/",
        secure=_use_secure_cookie(request, settings),
        httponly=True,
        samesite="lax",
    )


def set_csrf_cookie(request: Request, settings: AuthSettings, response: Response, nonce: str | None) -> None:
    if nonce:
        set_browser_cookie(request, settings, response, _CSRF_COOKIE, nonce)


def _csrf_signature(secret: bytes, purpose: str, nonce: str, expires: str) -> str:
    return hmac.digest(secret, f"{purpose}\0{nonce}\0{expires}".encode(), "sha256").hex()


def issue_csrf_token(
    request: Request, settings: AuthSettings, purpose: str, now: datetime
) -> tuple[str, str | None]:
    nonce = request.cookies.get(browser_cookie_name(request, settings, _CSRF_COOKIE), "")
    new_nonce = None
    if not is_random_token(nonce):
        nonce = new_nonce = new_token()
    expiry = str(int((now + timedelta(seconds=settings.csrf_ttl_seconds)).timestamp()))
    signature = _csrf_signature(settings.csrf_secret, purpose, nonce, expiry)
    return f"{expiry}.{signature}", new_nonce


def validate_csrf(
    request: Request, settings: AuthSettings, purpose: str, value: str, now: datetime
) -> bool:
    nonce = request.cookies.get(browser_cookie_name(request, settings, _CSRF_COOKIE), "")
    match = _CSRF_TOKEN.fullmatch(value)
    if not is_random_token(nonce) or not match or now.timestamp() >= int(match[1]):
        return False
    expected = _csrf_signature(settings.csrf_secret, purpose, nonce, match[1])
    return hmac.compare_digest(expected, match[2])


def form_text(form: FormData, name: str) -> str:
    values = form.getlist(name)
    return values[0] if len(values) == 1 and isinstance(values[0], str) else ""


async def read_form_fields(request: Request, *names: str) -> dict[str, str] | None:
    try:
        async with request.form(max_files=0, max_fields=8, max_part_size=4096) as form:
            return {name: form_text(form, name) for name in names}
    except MultipartParseError:
        return None
    except HTTPException as exc:
        if exc.status_code != 400:
            raise
        return None


def render_form(
    request: Request,
    settings: AuthSettings,
    page: FormPage,
    now: datetime,
    *,
    values: dict[str, str] | None = None,
    errors: dict[str, str] | None = None,
    error: str | None = None,
    status: str | None = None,
    status_code: int = 200,
    hidden_fields: dict[str, str] | None = None,
) -> Response:
    csrf_token, nonce = issue_csrf_token(request, settings, page.purpose, now)
    response = templates.TemplateResponse(
        request,
        "form.html",
        {
            "page": page,
            "title": page.title,
            "values": values or {},
            "errors": errors or {},
            "error": error,
            "status": status,
            "csrf_token": csrf_token,
            "hidden_fields": hidden_fields or {},
        },
        status_code=status_code,
        headers={"Cache-Control": "no-store"},
    )
    set_csrf_cookie(request, settings, response, nonce)
    return response
