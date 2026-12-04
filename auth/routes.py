from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from hashlib import sha256
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from starlette.exceptions import HTTPException
from starlette.responses import HTMLResponse, RedirectResponse, Response

from .config import AuthSettings, get_clock, get_settings
from .credentials import (
    DUMMY_PASSWORD_HASH,
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    EmailAddress,
    hash_password,
    normalize_email,
    validate_password,
    verify_password,
)
from .database import connect, create_account, find_account, insert_session, lock_account, session_email
from .forms import (
    FormField,
    FormPage,
    browser_cookie_name,
    form_text,
    is_random_token,
    new_token,
    render_form,
    set_browser_cookie,
    templates,
    validate_csrf,
)
from .limits import client_source, consume_limit

router = APIRouter(tags=["authentication"], default_response_class=HTMLResponse)

Settings = Annotated[AuthSettings, Depends(get_settings)]
Clock = Annotated[Callable[[], datetime], Depends(get_clock)]
_SESSION_COOKIE = "dev_mind_session"
_NO_STORE = {"Cache-Control": "no-store"}
_INVALID_CREDENTIALS = "The email or password is incorrect."
_EMAIL_FIELD = FormField("email", "Email address", "email", inputmode="email")
_SIGN_UP = FormPage(
    purpose="sign-up",
    action="/sign-up",
    title="Create an account",
    submit="Create account",
    fields=(
        _EMAIL_FIELD,
        FormField(
            "password", "Password", "new-password", type="password",
            hint=f"Use {MIN_PASSWORD_LENGTH}–{MAX_PASSWORD_LENGTH} characters.",
        ),
    ),
    link_url="/sign-in",
    link_label="Sign in",
)
_SIGN_IN = FormPage(
    purpose="sign-in",
    action="/sign-in",
    title="Sign in",
    submit="Sign in",
    fields=(_EMAIL_FIELD, FormField("password", "Password", "current-password", type="password")),
    link_url="/sign-up",
    link_label="Create an account",
)


@dataclass(frozen=True)
class Credentials:
    email: EmailAddress
    submitted_email: str
    password: str = field(repr=False)


async def _credentials(
    request: Request, settings: AuthSettings, page: FormPage, clock: Callable[[], datetime]
) -> Credentials | Response:
    try:
        async with request.form(max_files=0, max_fields=8, max_part_size=4096) as form:
            token = form_text(form, "csrf_token")
            raw_email = form_text(form, "email")
            raw_password = form_text(form, "password")
    except HTTPException as exc:
        if exc.status_code != 400:
            raise
        return render_form(
            request, settings, page, clock(),
            error="We couldn’t read the form. Enter your details and try again.",
            status_code=400,
        )
    now = clock()
    if not validate_csrf(request, settings, page.purpose, token, now):
        return render_form(
            request, settings, page, now,
            error="The form expired or could not be verified. Enter your details and try again.",
            status_code=403,
        )

    errors = {}
    try:
        email = normalize_email(raw_email)
    except ValueError as exc:
        errors["email"] = str(exc)
    try:
        password = validate_password(raw_password)
    except ValueError as exc:
        errors["password"] = str(exc)
    if errors:
        return render_form(
            request, settings, page, now,
            values={"email": raw_email}, errors=errors, status_code=422,
        )
    return Credentials(email, raw_email, password)


def _redirect(location: str) -> RedirectResponse:
    return RedirectResponse(location, status_code=303, headers=_NO_STORE)


@router.get("/sign-up")
async def sign_up_page(request: Request, settings: Settings, clock: Clock) -> Response:
    return render_form(request, settings, _SIGN_UP, clock())


@router.post("/sign-up")
async def sign_up(request: Request, settings: Settings, clock: Clock) -> Response:
    result = await _credentials(request, settings, _SIGN_UP, clock)
    if isinstance(result, Response):
        return result

    encoded_hash = await hash_password(result.password)
    async with await connect(settings.database_url) as connection:
        created = await create_account(connection, result.email, encoded_hash)
    if not created:
        return render_form(
            request, settings, _SIGN_UP, clock(),
            values={"email": result.submitted_email},
            errors={"email": "An account already uses this email address. Sign in or enter a different address."},
            status_code=409,
        )
    return _redirect("/sign-in?registered=1")


@router.get("/sign-in")
async def sign_in_page(request: Request, settings: Settings, clock: Clock) -> Response:
    status = None
    if request.query_params.get("registered") == "1":
        status = "Account created. You can now sign in."
    return render_form(request, settings, _SIGN_IN, clock(), status=status)


@router.post("/sign-in")
async def sign_in(request: Request, settings: Settings, clock: Clock) -> Response:
    result = await _credentials(request, settings, _SIGN_IN, clock)
    if isinstance(result, Response):
        return result

    limit = await consume_limit(
        settings.database_url, "sign-in", result.email.canonical, client_source(request),
        settings.sign_in_limit, clock(),
    )
    if not limit.allowed:
        response = render_form(
            request, settings, _SIGN_IN, clock(),
            values={"email": result.submitted_email},
            error="Too many sign-in attempts. Wait a few minutes and try again.",
            status_code=429,
        )
        response.headers["Retry-After"] = str(limit.retry_after_seconds)
        return response

    async with await connect(settings.database_url) as connection:
        snapshot = await find_account(connection, result.email.canonical)
    encoded_hash = snapshot.password_hash if snapshot else DUMMY_PASSWORD_HASH
    verified = await verify_password(result.password, encoded_hash)
    if snapshot and verified:
        token = new_token()
        async with await connect(settings.database_url) as connection:
            account = await lock_account(connection, snapshot.id)
            if account and account.credential_version == snapshot.credential_version:
                issued_at = clock()
                await insert_session(
                    connection, account, sha256(token.encode("ascii")).digest(), issued_at,
                    issued_at + timedelta(seconds=settings.session_ttl_seconds),
                )
            else:
                token = None
        if token:
            response = _redirect("/signed-in")
            set_browser_cookie(
                request, settings, response, _SESSION_COOKIE, token,
                max_age=settings.session_ttl_seconds,
            )
            return response
    return render_form(
        request, settings, _SIGN_IN, clock(),
        values={"email": result.submitted_email}, error=_INVALID_CREDENTIALS, status_code=401,
    )


@router.get("/signed-in")
async def signed_in_page(request: Request, settings: Settings, clock: Clock) -> Response:
    token = request.cookies.get(browser_cookie_name(request, settings, _SESSION_COOKIE), "")
    if not is_random_token(token):
        return _redirect("/sign-in")

    async with await connect(settings.database_url) as connection:
        email = await session_email(connection, sha256(token.encode("ascii")).digest(), clock())
    if email is None:
        return _redirect("/sign-in")
    return templates.TemplateResponse(
        request, "signed_in.html", {"title": "Signed in", "email": email}, headers=_NO_STORE,
    )
