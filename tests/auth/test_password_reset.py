import asyncio
from datetime import timedelta
from hashlib import sha256
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from auth import routes
from auth.config import AuthSettings, LimitPolicy
from auth.mail import get_reset_email_sender
from auth.migrate import migrate
from main import app

EMAIL = "Registered@example.com"
OLD_PASSWORD = "Original test password 123!"
NEW_PASSWORD = "  Néw test password 456!  "
PUBLIC_ORIGIN = "https://dev-mind.example"
CONFIRMATION = "If an account exists for that email address"


@pytest.fixture
async def settings(database_url):
    await migrate(database_url)
    return AuthSettings(
        database_url=database_url,
        csrf_secret=b"independent test secret for browser forms",
        public_app_url=PUBLIC_ORIGIN,
        recovery_limit=LimitPolicy(3, 4, 60),
    )


@pytest.fixture
def sent_mail(monkeypatch):
    messages = []

    def capture(recipient, link):
        messages.append((recipient, link))

    monkeypatch.setitem(app.dependency_overrides, get_reset_email_sender, lambda: capture)
    return messages


def link_fields(link):
    parsed = urlsplit(link)
    return parsed.path + "?" + parsed.query, parse_qs(parsed.query)["token"][0]


async def recover(client, form_token, email=EMAIL, *, headers=None):
    return await client.post(
        "/forgot-password",
        data={"csrf_token": await form_token(client, "/forgot-password"), "email": email},
        headers=headers,
    )


async def reset(client, form_token, link, password=NEW_PASSWORD):
    path, token = link_fields(link)
    return await client.post(
        "/reset-password",
        data={"csrf_token": await form_token(client, path), "token": token, "password": password},
    )


def assert_safe_headers(response):
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"


@pytest.mark.parametrize("invalid_csrf", [{}, {"csrf_token": "invalid"}])
async def test_reset_forms_and_csrf(
    invalid_csrf, client_for, form_token, submit, sent_mail, query, bootstrap,
):
    async with client_for() as client:
        sign_in = await client.get("/sign-in")
        form = bootstrap(sign_in)["props"]["form"]
        assert ["/forgot-password", "Forgot your password?"] in form["additional_links"]
        assert form["link_url"] == "/sign-up"
        forgot = await client.get("/forgot-password")
        assert 'for="email"' in forgot.text and 'href="/sign-in"' in forgot.text
        malformed = await recover(client, form_token, "not-an-email")
        assert malformed.status_code == 422
        assert 'id="email-error"' in malformed.text and 'aria-describedby="email-error"' in malformed.text
        assert await query("SELECT operation FROM auth_rate_limits") == []

        assert (await submit(client, "/sign-up", EMAIL, OLD_PASSWORD)).status_code == 303
        rejected = await client.post("/forgot-password", data={"email": EMAIL, **invalid_csrf})
        assert rejected.status_code == 403
        assert await query("SELECT * FROM auth_password_reset_tokens") == []
        assert await query("SELECT * FROM auth_rate_limits") == []
        assert sent_mail == []

        assert (await recover(client, form_token)).status_code == 200
        path, token = link_fields(sent_mail[0][1])
        page = await client.get(path)
        assert 'for="password"' in page.text and 'href="/sign-in"' in page.text
        assert 'action="/reset-password"' in page.text
        assert_safe_headers(page)

        accounts = await query("SELECT * FROM auth_accounts")
        tokens = await query("SELECT * FROM auth_password_reset_tokens")
        rejected = await client.post(
            "/reset-password", data={"token": token, "password": NEW_PASSWORD, **invalid_csrf}
        )
        assert rejected.status_code == 403
        assert_safe_headers(rejected)
        assert await query("SELECT * FROM auth_accounts") == accounts
        assert await query("SELECT * FROM auth_password_reset_tokens") == tokens
        assert len(sent_mail) == 1


async def test_recovery_configuration_does_not_disable_sign_in(database_url, submit, monkeypatch):
    await migrate(database_url)
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("AUTH_CSRF_SECRET", "disposable test secret for browser forms")
    monkeypatch.setenv("AUTH_RECOVERY_SOURCE_LIMIT", "invalid")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://127.0.0.1",
    ) as client:
        assert (await submit(client, "/sign-up", EMAIL, OLD_PASSWORD)).status_code == 303
        assert (await submit(client, "/sign-in", EMAIL, OLD_PASSWORD)).status_code == 303
        assert (await client.get("/signed-in")).status_code == 200
        assert (await client.get("/forgot-password")).status_code == 503
        unavailable = await client.get("/reset-password?token=malformed")
        assert unavailable.status_code == 503
        assert_safe_headers(unavailable)
        wrong_method = await client.put("/reset-password")
        assert wrong_method.status_code == 405
        assert_safe_headers(wrong_method)


async def test_account_quota_spans_sources_and_failures_remain_generic(
    client_for, form_token, submit, sent_mail, clock, monkeypatch, caplog
):
    async with client_for() as first, client_for("192.0.2.2") as second:
        assert (await submit(first, "/sign-up", EMAIL, OLD_PASSWORD)).status_code == 303
        known = await recover(first, form_token, " REGISTERED@example.com ")
        unknown = await recover(second, form_token, "unknown@example.com")
        assert sent_mail[0][0] == EMAIL
        assert len(sent_mail) == 1

        def failing_sender(recipient, link):
            sent_mail.append((recipient, link))
            raise RuntimeError(f"test-smtp-secret {link}")

        monkeypatch.setitem(app.dependency_overrides, get_reset_email_sender, lambda: failing_sender)
        failed = await recover(second, form_token)
        assert len(sent_mail) == 2
        assert (await recover(first, form_token)).status_code == 200
        throttled = await recover(second, form_token)
        assert len(sent_mail) == 3
        for response in (known, unknown, failed, throttled):
            assert response.status_code == 200
            assert CONFIRMATION in response.text
            assert "Retry-After" not in response.headers
        assert "Password reset email delivery failed" in caplog.text
        assert "test-smtp-secret" not in caplog.text and sent_mail[1][1] not in caplog.text

        clock.advance(60)
        assert (await recover(second, form_token)).status_code == 200
        assert len(sent_mail) == 4


async def test_source_quota_spans_accounts_and_clients(client_for, form_token, submit, sent_mail, clock):
    async with client_for() as first, client_for() as second:
        assert (await submit(first, "/sign-up", EMAIL, OLD_PASSWORD)).status_code == 303
        for index in range(4):
            client = first if index % 2 == 0 else second
            assert (await recover(client, form_token, f"unknown{index}@example.com")).status_code == 200
        response = await recover(second, form_token)
        assert response.status_code == 200 and CONFIRMATION in response.text
        assert sent_mail == []
        clock.advance(60)
        assert (await recover(first, form_token)).status_code == 200
        assert len(sent_mail) == 1


async def test_canonical_link_digest_and_delivery_after_response(
    client_for, form_token, submit, clock, query, monkeypatch
):
    observed = []
    delivered = []

    def capture(recipient, link):
        assert observed == ["response complete"]
        delivered.append((recipient, link))

    async def watch_response(scope, receive, send):
        async def observe(message):
            await send(message)
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                observed.append("response complete")

        await app(scope, receive, observe)

    monkeypatch.setitem(app.dependency_overrides, get_reset_email_sender, lambda: capture)
    async with client_for() as registration:
        assert (await submit(registration, "/sign-up", EMAIL, OLD_PASSWORD)).status_code == 303
        csrf = await form_token(registration, "/forgot-password")
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=watch_response), base_url="https://incoming.example",
            cookies=dict(registration.cookies.items()),
        ) as client:
            response = await client.post(
                "/forgot-password",
                data={"csrf_token": csrf, "email": EMAIL},
                headers={"X-Forwarded-Host": "forwarded.example"},
            )
        assert response.status_code == 200
        [(recipient, link)] = delivered
        assert recipient == EMAIL and link.startswith(PUBLIC_ORIGIN + "/reset-password?")
        path, token = link_fields(link)
        assert await query(
            "SELECT token_digest, credential_version, created_at, expires_at FROM auth_password_reset_tokens"
        ) == [(sha256(token.encode("ascii")).digest(), 1, clock(), clock() + timedelta(minutes=30))]
        assert_safe_headers(await registration.get(path))


async def test_reset_validity_expiry_and_revocation(
    client_for, form_token, submit, sent_mail, query, clock, bootstrap,
):
    async with client_for() as existing, client_for("192.0.2.2") as recovery:
        assert (await submit(existing, "/sign-up", EMAIL, OLD_PASSWORD)).status_code == 303
        assert (await submit(existing, "/sign-in", EMAIL, OLD_PASSWORD)).status_code == 303
        assert (await existing.get("/signed-in")).status_code == 200
        assert (await recover(recovery, form_token)).status_code == 200
        expired = sent_mail[-1][1]
        expired_path, _ = link_fields(expired)
        clock.advance(1799)
        assert (await recovery.get(expired_path)).status_code == 200
        clock.advance(1)
        stale = await recovery.get(expired_path)
        assert stale.status_code == 400 and 'href="/forgot-password"' in stale.text
        assert_safe_headers(stale)
        malformed = await recovery.get("/reset-password?token=malformed")
        assert malformed.status_code == 400
        assert_safe_headers(malformed)

        for _ in range(2):
            assert (await recover(recovery, form_token)).status_code == 200
        valid, other = (message[1] for message in sent_mail[-2:])
        valid_path, _ = link_fields(valid)
        csrf = await form_token(recovery, valid_path)
        assert (await recovery.get(valid_path)).status_code == 200
        rejected = await reset(recovery, form_token, valid, "short")
        assert rejected.status_code == 422 and 'id="password-error"' in rejected.text
        assert_safe_headers(rejected)
        assert (await recovery.get(valid_path)).status_code == 200
        success = await reset(recovery, form_token, valid)
        assert success.status_code == 303 and success.headers["location"] == "/sign-in?reset=1"
        assert_safe_headers(success)
        sign_in = await recovery.get(success.headers["location"])
        assert sign_in.status_code == 200
        assert bootstrap(sign_in)["props"]["status"] == "Password updated. Sign in with your new password."
        assert link_fields(valid)[1] not in sign_in.text

        assert await query("SELECT credential_version FROM auth_accounts") == [(2,)]
        assert await query("SELECT * FROM auth_sessions") == []
        for path in ("/dashboard", "/signed-in"):
            revoked = await existing.get(path)
            assert revoked.status_code == 303
            assert revoked.headers["location"] == "/sign-in"
            assert not revoked.content
        assert (await submit(existing, "/sign-in", EMAIL, OLD_PASSWORD)).status_code == 401
        assert (await submit(recovery, "/sign-in", EMAIL, NEW_PASSWORD)).status_code == 303
        for revoked_path, token in [
            link_fields(link) for link in (valid, other, expired)
        ] + [("/reset-password?token=malformed", "malformed")]:
            page = await recovery.get(revoked_path)
            assert page.status_code == 400 and 'href="/forgot-password"' in page.text
            result = await recovery.post("/reset-password", data={
                "csrf_token": csrf,
                "token": token, "password": OLD_PASSWORD,
            })
            assert result.status_code == 400 and 'href="/forgot-password"' in result.text
            assert_safe_headers(result)
        assert await query("SELECT credential_version FROM auth_accounts") == [(2,)]


@pytest.mark.parametrize("same_token", [True, False])
async def test_parallel_reset_has_one_winner(
    same_token, client_for, form_token, submit, sent_mail, query, monkeypatch
):
    async with client_for() as first, client_for("192.0.2.2") as second:
        assert (await submit(first, "/sign-up", EMAIL, OLD_PASSWORD)).status_code == 303
        assert (await recover(first, form_token)).status_code == 200
        first_link = sent_mail[-1][1]
        if not same_token:
            assert (await recover(second, form_token)).status_code == 200
        second_link = sent_mail[-1][1]
        barrier = asyncio.Barrier(2)
        original = routes.hash_password

        async def together(password):
            hashed = await original(password)
            await asyncio.wait_for(barrier.wait(), timeout=5)
            return hashed

        monkeypatch.setattr(routes, "hash_password", together)
        results = await asyncio.gather(
            reset(first, form_token, first_link), reset(second, form_token, second_link)
        )
        assert sorted(response.status_code for response in results) == [303, 400]
        assert await query("SELECT credential_version FROM auth_accounts") == [(2,)]
        assert await query("SELECT * FROM auth_password_reset_tokens") == []


@pytest.mark.parametrize("stale_operation", ["sign-in", "recovery"])
async def test_reset_prevents_stale_account_writes(
    stale_operation, client_for, form_token, submit, sent_mail, query, monkeypatch
):
    async with client_for() as stale, client_for("192.0.2.2") as winner:
        assert (await submit(stale, "/sign-up", EMAIL, OLD_PASSWORD)).status_code == 303
        assert (await recover(winner, form_token)).status_code == 200
        snapshot_observed = asyncio.Event()
        release = asyncio.Event()
        attribute = "verify_password" if stale_operation == "sign-in" else "find_account"
        original = getattr(routes, attribute)

        async def pause(*args, **kwargs):
            result = await original(*args, **kwargs)
            assert result is not None
            snapshot_observed.set()
            await asyncio.wait_for(release.wait(), timeout=5)
            return result

        monkeypatch.setattr(routes, attribute, pause)
        pending_request = (
            submit(stale, "/sign-in", EMAIL, OLD_PASSWORD)
            if stale_operation == "sign-in"
            else recover(stale, form_token)
        )
        async with asyncio.TaskGroup() as group:
            pending = group.create_task(pending_request)
            await asyncio.wait_for(snapshot_observed.wait(), timeout=5)
            assert (await reset(winner, form_token, sent_mail[0][1])).status_code == 303
            release.set()
        response = pending.result()
        assert response.status_code == (401 if stale_operation == "sign-in" else 200)
        assert await query("SELECT * FROM auth_sessions") == []
        assert await query("SELECT * FROM auth_password_reset_tokens") == []
        assert len(sent_mail) == 1


async def test_reset_rolls_back_on_database_failure(
    client_for, form_token, submit, sent_mail, query
):
    async with client_for() as client:
        assert (await submit(client, "/sign-up", EMAIL, OLD_PASSWORD)).status_code == 303
        assert (await submit(client, "/sign-in", EMAIL, OLD_PASSWORD)).status_code == 303
        for _ in range(2):
            assert (await recover(client, form_token)).status_code == 200
        path, token = link_fields(sent_mail[0][1])
        csrf = await form_token(client, path)
        state_queries = (
            "SELECT * FROM auth_accounts",
            "SELECT * FROM auth_sessions ORDER BY token_digest",
            "SELECT * FROM auth_password_reset_tokens ORDER BY token_digest",
        )
        before = [await query(statement) for statement in state_queries]
        await query("""
            CREATE FUNCTION fail_token_revocation() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'test reset rollback'; END;
            $$
        """)
        await query("""
            CREATE TRIGGER fail_token_revocation AFTER DELETE ON auth_password_reset_tokens
            FOR EACH STATEMENT EXECUTE FUNCTION fail_token_revocation()
        """)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="https://127.0.0.1", cookies=client.cookies,
        ) as failing:
            response = await failing.post(
                "/reset-password", data={"csrf_token": csrf, "token": token, "password": NEW_PASSWORD},
            )
        assert response.status_code == 503
        assert_safe_headers(response)
        assert [await query(statement) for statement in state_queries] == before
        assert (await client.get("/signed-in")).status_code == 200
        assert (await submit(client, "/sign-in", EMAIL, OLD_PASSWORD)).status_code == 303
        assert (await client.get(path)).status_code == 200
        assert (await client.get(link_fields(sent_mail[1][1])[0])).status_code == 200
        await query("DROP TRIGGER fail_token_revocation ON auth_password_reset_tokens")
        assert (await reset(client, form_token, sent_mail[0][1])).status_code == 303
