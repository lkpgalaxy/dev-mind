import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from hashlib import sha256
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from psycopg import Error as DatabaseError
from starlette.background import BackgroundTask
from starlette.responses import HTMLResponse, RedirectResponse, Response

from .config import AuthSettings, get_clock, get_recovery_settings, get_settings, reset_link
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
from .database import (
    change_password,
    connect,
    create_account,
    find_account,
    insert_reset_token,
    insert_session,
    lock_account,
    revoke_session,
    session_email,
    valid_reset_account_id,
)
from .forms import (
    FormField,
    FormPage,
    browser_cookie_name,
    expire_browser_cookie,
    is_random_token,
    issue_csrf_token,
    new_token,
    read_form_fields,
    render_form,
    set_browser_cookie,
    set_csrf_cookie,
    templates,
    validate_csrf,
)
from .limits import client_source, consume_limit
from .mail import ResetEmailSender, deliver_reset_email, get_reset_email_sender
from .ui import NO_STORE, render_auth_form, render_ui

router = APIRouter(tags=["authentication"], default_response_class=HTMLResponse)
logger = logging.getLogger(__name__)

Settings = Annotated[AuthSettings, Depends(get_settings)]
RecoverySettings = Annotated[AuthSettings, Depends(get_recovery_settings)]
Clock = Annotated[Callable[[], datetime], Depends(get_clock)]
_SESSION_COOKIE = "dev_mind_session"
_SIGN_OUT_PURPOSE = "sign-out"
RESET_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
_INVALID_CREDENTIALS = "The email or password is incorrect."
_UNREADABLE_FORM = "We couldn’t read the form. Enter your details and try again."
_INVALID_CSRF = "The form expired or could not be verified. Enter your details and try again."
_RECOVERY_CONFIRMATION = "If an account exists for that email address, we’ll send a password reset link."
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
    additional_links=(("/forgot-password", "Forgot your password?"),),
)
_FORGOT_PASSWORD = FormPage(
    purpose="forgot-password",
    action="/forgot-password",
    title="Forgot your password?",
    submit="Send reset link",
    fields=(_EMAIL_FIELD,),
    link_url="/sign-in",
    link_label="Back to sign in",
)
_RESET_PASSWORD = FormPage(
    purpose="reset-password",
    action="/reset-password",
    title="Reset your password",
    submit="Set new password",
    fields=(
        FormField(
            "password", "New password", "new-password", type="password",
            hint=f"Use {MIN_PASSWORD_LENGTH}–{MAX_PASSWORD_LENGTH} characters.",
        ),
    ),
    link_url="/sign-in",
    link_label="Back to sign in",
    additional_links=(("/forgot-password", "Request a new password reset link"),),
)


@dataclass(frozen=True)
class Credentials:
    email: EmailAddress
    submitted_email: str
    password: str = field(repr=False)


async def _credentials(
    request: Request, settings: AuthSettings, page: FormPage, clock: Callable[[], datetime]
) -> Credentials | Response:
    fields = await read_form_fields(request, "csrf_token", "email", "password")
    if fields is None:
        return render_auth_form(
            request, settings, page, clock(),
            error=_UNREADABLE_FORM, status_code=400,
        )
    now = clock()
    if not validate_csrf(request, settings, page.purpose, fields["csrf_token"], now):
        return render_auth_form(
            request, settings, page, now,
            error=_INVALID_CSRF, status_code=403,
        )

    errors = {}
    raw_email = fields["email"]
    try:
        email = normalize_email(raw_email)
    except ValueError as exc:
        errors["email"] = str(exc)
    try:
        password = validate_password(fields["password"])
    except ValueError as exc:
        errors["password"] = str(exc)
    if errors:
        return render_auth_form(
            request, settings, page, now,
            email=raw_email, errors=errors, status_code=422,
        )
    return Credentials(email, raw_email, password)


def _redirect(location: str) -> RedirectResponse:
    return RedirectResponse(location, status_code=303, headers=NO_STORE)


def _session_digest(request: Request, settings: AuthSettings) -> bytes | None:
    token = request.cookies.get(browser_cookie_name(request, settings, _SESSION_COOKIE), "")
    if is_random_token(token):
        return sha256(token.encode("ascii")).digest()
    return None


async def _session_account_email(
    request: Request, settings: AuthSettings, clock: Callable[[], datetime],
) -> str | None:
    digest = _session_digest(request, settings)
    if digest is None:
        return None
    async with await connect(settings.database_url) as connection:
        return await session_email(connection, digest, clock())


async def _has_session(request: Request, settings: AuthSettings, clock: Callable[[], datetime]) -> bool:
    try:
        return await _session_account_email(request, settings, clock) is not None
    except DatabaseError:
        logger.warning("The optional session check failed")
        return False


def _welcome_settings() -> AuthSettings | None:
    try:
        return get_settings()
    except HTTPException:
        return None


@router.get("/", tags=["pages"])
async def welcome_page(
    request: Request, settings: Annotated[AuthSettings | None, Depends(_welcome_settings)], clock: Clock,
) -> Response:
    signed_in = settings is not None and await _has_session(request, settings, clock)
    return render_ui(request, "welcome", {"signed_in": signed_in})


@router.get("/sign-up")
async def sign_up_page(request: Request, settings: Settings, clock: Clock) -> Response:
    signed_in = await _has_session(request, settings, clock)
    return render_auth_form(request, settings, _SIGN_UP, clock(), signed_in=signed_in)


@router.post("/sign-up")
async def sign_up(request: Request, settings: Settings, clock: Clock) -> Response:
    result = await _credentials(request, settings, _SIGN_UP, clock)
    if isinstance(result, Response):
        return result

    encoded_hash = await hash_password(result.password)
    async with await connect(settings.database_url) as connection:
        created = await create_account(connection, result.email, encoded_hash)
    if not created:
        return render_auth_form(
            request, settings, _SIGN_UP, clock(),
            email=result.submitted_email,
            errors={"email": "An account already uses this email address. Sign in or enter a different address."},
            status_code=409,
        )
    return _redirect("/sign-in?registered=1")


@router.get("/sign-in")
async def sign_in_page(request: Request, settings: Settings, clock: Clock) -> Response:
    status = None
    if request.query_params.get("reset") == "1":
        status = "Password updated. Sign in with your new password."
    elif request.query_params.get("registered") == "1":
        status = "Account created. You can now sign in."
    signed_in = await _has_session(request, settings, clock)
    return render_auth_form(request, settings, _SIGN_IN, clock(), status=status, signed_in=signed_in)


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
        response = render_auth_form(
            request, settings, _SIGN_IN, clock(),
            email=result.submitted_email,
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
            response = _redirect("/dashboard")
            set_browser_cookie(
                request, settings, response, _SESSION_COOKIE, token,
                max_age=settings.session_ttl_seconds,
            )
            return response
    return render_auth_form(
        request, settings, _SIGN_IN, clock(),
        email=result.submitted_email, error=_INVALID_CREDENTIALS, status_code=401,
    )


def _render_dashboard(
    request: Request, settings: AuthSettings, now: datetime, *,
    email: str | None = None, error: str | None = None, status_code: int = 200,
) -> Response:
    csrf_token, nonce = issue_csrf_token(request, settings, _SIGN_OUT_PURPOSE, now)
    response = render_ui(request, "dashboard", {
        "email": email, "csrf_token": csrf_token, "error": error,
    }, status_code=status_code)
    set_csrf_cookie(request, settings, response, nonce)
    return response


@router.get("/dashboard")
@router.get("/signed-in")
async def dashboard_page(request: Request, settings: Settings, clock: Clock) -> Response:
    try:
        email = await _session_account_email(request, settings, clock)
    except DatabaseError:
        logger.warning("The dashboard session check failed")
        raise HTTPException(status_code=503, detail="Dashboard is unavailable", headers=NO_STORE) from None
    if email is None:
        return _redirect("/sign-in")
    return _render_dashboard(request, settings, clock(), email=email)


@router.post("/sign-out")
async def sign_out(request: Request, settings: Settings, clock: Clock) -> Response:
    fields = await read_form_fields(request, "csrf_token")
    now = clock()
    if fields is None:
        return _render_dashboard(request, settings, now, error=_UNREADABLE_FORM, status_code=400)
    if not validate_csrf(request, settings, _SIGN_OUT_PURPOSE, fields["csrf_token"], now):
        return _render_dashboard(request, settings, now, error=_INVALID_CSRF, status_code=403)

    digest = _session_digest(request, settings)
    if digest is not None:
        try:
            async with await connect(settings.database_url) as connection:
                await revoke_session(connection, digest)
        except DatabaseError:
            logger.warning("The sign-out transaction failed")
            return _render_dashboard(
                request, settings, clock(), error="We couldn’t sign you out. Try again in a moment.", status_code=503,
            )
    response = _redirect("/")
    expire_browser_cookie(request, settings, response, _SESSION_COOKIE)
    return response


@router.get("/forgot-password")
async def forgot_password_page(request: Request, settings: RecoverySettings, clock: Clock) -> Response:
    return render_form(request, settings, _FORGOT_PASSWORD, clock())


async def _issue_reset_message(
    settings: AuthSettings, canonical_email: str, clock: Callable[[], datetime]
) -> tuple[str, str] | None:
    async with await connect(settings.database_url) as connection:
        snapshot = await find_account(connection, canonical_email)
        if snapshot is None:
            return None

        token = new_token()
        try:
            url = reset_link(settings.public_app_url, token)
        except ValueError:
            logger.warning("Password reset email is unavailable. Check PUBLIC_APP_URL.")
            return None

        account = await lock_account(connection, snapshot.id)
        if account is None or account.credential_version != snapshot.credential_version:
            return None
        issued_at = clock()
        await insert_reset_token(
            connection, account, sha256(token.encode("ascii")).digest(), issued_at,
            issued_at + timedelta(seconds=settings.reset_token_ttl_seconds),
        )
    return account.email, url


@router.post("/forgot-password")
async def forgot_password(
    request: Request,
    settings: RecoverySettings,
    clock: Clock,
    sender: Annotated[ResetEmailSender, Depends(get_reset_email_sender)],
) -> Response:
    fields = await read_form_fields(request, "csrf_token", "email")
    if fields is None:
        return render_form(
            request, settings, _FORGOT_PASSWORD, clock(), error=_UNREADABLE_FORM, status_code=400,
        )
    now = clock()
    if not validate_csrf(request, settings, _FORGOT_PASSWORD.purpose, fields["csrf_token"], now):
        return render_form(
            request, settings, _FORGOT_PASSWORD, now, error=_INVALID_CSRF, status_code=403,
        )
    try:
        email = normalize_email(fields["email"])
    except ValueError as exc:
        return render_form(
            request, settings, _FORGOT_PASSWORD, now,
            values={"email": fields["email"]}, errors={"email": str(exc)}, status_code=422,
        )

    message = None
    try:
        limit = await consume_limit(
            settings.database_url, "password-recovery", email.canonical, client_source(request),
            settings.recovery_limit, now,
        )
        if limit.allowed:
            message = await _issue_reset_message(settings, email.canonical, clock)
    except DatabaseError:
        logger.warning("Password reset request could not be recorded")

    response = render_form(request, settings, _FORGOT_PASSWORD, clock(), status=_RECOVERY_CONFIRMATION)
    if message is not None:
        response.background = BackgroundTask(deliver_reset_email, sender, *message)
    return response


def _reset_unavailable(request: Request, status_code: int, message: str) -> Response:
    return templates.TemplateResponse(
        request, "reset_unavailable.html", {"title": "Reset your password", "message": message},
        headers=RESET_HEADERS, status_code=status_code,
    )


def _reset_form(
    request: Request, settings: AuthSettings, now: datetime, token: str, *,
    status_code: int = 200, error: str | None = None, errors: dict[str, str] | None = None,
) -> Response:
    response = render_form(
        request, settings, _RESET_PASSWORD, now, hidden_fields={"token": token},
        status_code=status_code, error=error, errors=errors,
    )
    response.headers.update(RESET_HEADERS)
    return response


_RESET_LINK_UNUSABLE = "This password reset link is invalid or has expired."
_RESET_RETRY = "We couldn’t reset your password. Try again in a moment."


async def _reset_account_id(settings: AuthSettings, token: str, now: datetime) -> int | None:
    async with await connect(settings.database_url) as connection:
        return await valid_reset_account_id(connection, sha256(token.encode("ascii")).digest(), now)


@router.get("/reset-password")
async def reset_password_page(request: Request, settings: RecoverySettings, clock: Clock) -> Response:
    tokens = request.query_params.getlist("token")
    if len(tokens) != 1 or not is_random_token(tokens[0]):
        return _reset_unavailable(request, 400, _RESET_LINK_UNUSABLE)
    token = tokens[0]
    try:
        account_id = await _reset_account_id(settings, token, clock())
    except DatabaseError:
        logger.warning("Password reset link could not be checked")
        return _reset_unavailable(request, 503, _RESET_RETRY)
    if account_id is None:
        return _reset_unavailable(request, 400, _RESET_LINK_UNUSABLE)
    return _reset_form(request, settings, clock(), token)


@router.post("/reset-password")
async def reset_password(request: Request, settings: RecoverySettings, clock: Clock) -> Response:
    fields = await read_form_fields(request, "csrf_token", "token", "password")
    if fields is None:
        return _reset_unavailable(request, 400, _UNREADABLE_FORM)
    now = clock()
    token = fields["token"]
    token_well_formed = is_random_token(token)
    if not validate_csrf(request, settings, _RESET_PASSWORD.purpose, fields["csrf_token"], now):
        if token_well_formed:
            return _reset_form(request, settings, now, token, status_code=403, error=_INVALID_CSRF)
        return _reset_unavailable(request, 403, _INVALID_CSRF)
    if not token_well_formed:
        return _reset_unavailable(request, 400, _RESET_LINK_UNUSABLE)

    try:
        account_id = await _reset_account_id(settings, token, now)
        if account_id is None:
            return _reset_unavailable(request, 400, _RESET_LINK_UNUSABLE)
        try:
            password = validate_password(fields["password"])
        except ValueError as exc:
            return _reset_form(
                request, settings, clock(), token, status_code=422, errors={"password": str(exc)},
            )
        password_hash = await hash_password(password)
        digest = sha256(token.encode("ascii")).digest()
        async with await connect(settings.database_url) as connection:
            account = await lock_account(connection, account_id)
            if account is None or await valid_reset_account_id(connection, digest, clock()) != account_id:
                return _reset_unavailable(request, 400, _RESET_LINK_UNUSABLE)
            await change_password(connection, account_id, password_hash)
    except DatabaseError:
        logger.warning("Password reset transaction failed")
        return _reset_form(request, settings, clock(), token, status_code=503, error=_RESET_RETRY)
    return RedirectResponse("/sign-in?reset=1", status_code=303, headers=RESET_HEADERS)
