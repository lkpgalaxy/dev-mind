import asyncio
import unicodedata
from dataclasses import replace
from hashlib import sha256
from http.cookies import SimpleCookie
from secrets import token_urlsafe

import pytest
from argon2 import PasswordHasher
from psycopg.errors import UniqueViolation

from auth import routes

_SESSION_COOKIE = "__Host-dev_mind_session"


async def test_forms_link_and_expose_validation_and_completion(client_for, submit):
    async with client_for() as browser:
        for path, link, autocomplete in (
            ("/sign-up", "/sign-in", "new-password"),
            ("/sign-in", "/sign-up", "current-password"),
        ):
            page = await browser.get(path)
            assert page.status_code == 200
            assert page.headers["Cache-Control"] == "no-store"
            assert f'<a href="{link}">' in page.text
            assert f'<form method="post" action="{path}"' in page.text
            assert '<label for="email">' in page.text
            assert '<label for="password">' in page.text
            assert f'autocomplete="{autocomplete}"' in page.text
            assert '<button type="submit">' in page.text

            for password in ("s" * 14, "s" * 129):
                invalid = await submit(browser, path, '<img src=x onerror="alert(1)">', password)
                assert invalid.status_code == 422
                assert 'role="alert"' in invalid.text
                assert 'aria-invalid="true"' in invalid.text
                assert 'aria-describedby="email-error"' in invalid.text
                assert 'id="password-error"' in invalid.text
                assert "Enter a valid email address." in invalid.text
                assert "15–128 characters" in invalid.text
                assert "&lt;img" in invalid.text
                assert "<img" not in invalid.text
                assert password not in invalid.text

        signup = await submit(browser, "/sign-up", "person@example.com")
        assert signup.status_code == 303
        assert signup.headers["location"] == "/sign-in?registered=1"
        assert _SESSION_COOKIE not in browser.cookies
        signin = await browser.get(signup.headers["location"])
        assert '<p role="status">Account created.' in signin.text


async def test_csrf_rejects_bad_tokens_without_writing(client_for, form_token, query, clock, settings):
    email = "person@example.com"
    password = "A test password 123!"
    async with client_for() as browser, client_for() as other:
        for path, wrong in (("/sign-up", "/sign-in"), ("/sign-in", "/sign-up")):
            values = {"email": email, "password": password}
            expired = await form_token(browser, path)
            clock.advance(settings.csrf_ttl_seconds)
            another_purpose = await form_token(browser, wrong)
            another_browser = await form_token(other, path)
            for token in (None, "☃", another_purpose, another_browser, expired):
                data = {**values, "csrf_token": token} if token else values
                response = await browser.post(path, data=data)
                assert response.status_code == 403
                assert response.headers["Cache-Control"] == "no-store"
                assert 'role="alert"' in response.text
                assert 'name="csrf_token"' in response.text
                assert _SESSION_COOKIE not in response.cookies
    for table in ("auth_accounts", "auth_sessions", "auth_rate_limits"):
        assert await query(f"SELECT count(*) FROM {table}") == [(0,)]


async def test_opening_another_form_does_not_invalidate_first(client_for, form_token):
    async with client_for() as browser:
        signup_token = await form_token(browser, "/sign-up")
        await form_token(browser, "/sign-in")
        response = await browser.post(
            "/sign-up",
            data={
                "csrf_token": signup_token, "email": "person@example.com",
                "password": "A test password 123!",
            },
        )
        assert response.status_code == 303


@pytest.mark.parametrize("path", ["/sign-up", "/sign-in"])
async def test_csrf_expires_while_post_body_is_streamed(
    path, client_for, submit, delayed_submit, settings, query
):
    email = "person@example.com"
    async with client_for() as browser:
        if path == "/sign-in":
            assert (await submit(browser, "/sign-up", email)).status_code == 303
        accounts_before = await query("SELECT * FROM auth_accounts")
        response = await delayed_submit(browser, path, email, settings.csrf_ttl_seconds)
        assert response.status_code == 403
        assert 'role="alert"' in response.text
        assert _SESSION_COOKIE not in response.cookies
    assert await query("SELECT * FROM auth_accounts") == accounts_before
    assert await query("SELECT * FROM auth_sessions") == []
    assert await query("SELECT * FROM auth_rate_limits") == []


@pytest.mark.parametrize("length", [15, 128])
async def test_password_boundaries_preserve_unicode_and_whitespace(length, client_for, submit):
    password = " e\u0301" + "数" * (length - 4) + " "
    assert len(password) == length
    async with client_for() as browser:
        assert (await submit(browser, "/sign-up", "user@example.com", password)).status_code == 303
        assert (await submit(browser, "/sign-in", "user@example.com", password)).status_code == 303
        if length == 128:
            for changed in (password.strip(), unicodedata.normalize("NFC", password)):
                assert (await submit(browser, "/sign-in", "user@example.com", changed)).status_code == 401


async def test_unique_canonical_email_across_concurrent_registrations(
    client_for, submit, query, monkeypatch
):
    original_create = routes.create_account
    barrier = asyncio.Barrier(2)

    async def synchronized_create(*args):
        await asyncio.wait_for(barrier.wait(), timeout=5)
        return await original_create(*args)

    monkeypatch.setattr(routes, "create_account", synchronized_create)
    emails = ["  Alias@Example.COM ", "alias@EXAMPLE.com"]
    passwords = ["First registration password!", "Other registration password!"]
    async with client_for() as first, client_for("192.0.2.2") as second:
        results = await asyncio.gather(
            submit(first, "/sign-up", emails[0], passwords[0]),
            submit(second, "/sign-up", emails[1], passwords[1]),
        )
        assert sorted(response.status_code for response in results) == [303, 409]
        winner = next(index for index, response in enumerate(results) if response.status_code == 303)
        [(registered, canonical, encoded_hash)] = await query(
            "SELECT email, canonical_email, password_hash FROM auth_accounts"
        )
        assert registered == ("Alias" if winner == 0 else "alias") + "@example.com"
        assert canonical == "alias@example.com"
        assert encoded_hash.startswith("$argon2id$v=")
        assert PasswordHasher().verify(encoded_hash, passwords[winner])

        monkeypatch.setattr(routes, "create_account", original_create)
        duplicate = await submit(first, "/sign-up", " ALIAS@example.com ")
        assert duplicate.status_code == 409
        assert "An account already uses this email address." in duplicate.text
        assert (await submit(first, "/sign-in", " ALIAS@example.com ", passwords[winner])).status_code == 303
    with pytest.raises(UniqueViolation):
        await query(
            "INSERT INTO auth_accounts (email, canonical_email, password_hash) VALUES (%s,%s,%s)",
            ("ALIAS@example.com", canonical, encoded_hash),
        )
    assert await query("SELECT count(*) FROM auth_accounts") == [(1,)]


async def test_sign_in_creates_fresh_digest_bound_sessions(client_for, submit, query, settings, clock):
    async with client_for() as browser, client_for() as unauthenticated:
        assert (await submit(browser, "/sign-up", "Person@EXAMPLE.com")).status_code == 303
        sign_in = await submit(browser, "/sign-in", " person@example.com ")
        assert sign_in.status_code == 303
        assert sign_in.headers["location"] == "/signed-in"
        assert sign_in.headers["Cache-Control"] == "no-store"
        cookie = SimpleCookie(sign_in.headers["set-cookie"])[_SESSION_COOKIE]
        assert cookie["httponly"] and cookie["secure"]
        assert cookie["samesite"] == "lax"
        assert cookie["path"] == "/"
        assert not cookie["domain"]
        assert cookie["max-age"] == str(settings.session_ttl_seconds)
        first_token = cookie.value

        page = await browser.get("/signed-in")
        assert page.status_code == 200
        assert page.headers["Cache-Control"] == "no-store"
        assert "Person@example.com" in page.text
        assert (await submit(browser, "/sign-in", "person@example.com")).status_code == 303
        second_token = browser.cookies[_SESSION_COOKIE]
        assert first_token != second_token
        rows = await query(
            "SELECT token_digest, extract(epoch FROM expires_at - created_at) FROM auth_sessions"
        )
        assert set(rows) == {
            (sha256(token.encode()).digest(), settings.session_ttl_seconds)
            for token in (first_token, second_token)
        }

        for token in (None, "malformed", token_urlsafe(32)):
            headers = {"Cookie": f"{_SESSION_COOKIE}={token}"} if token else {}
            response = await unauthenticated.get("/signed-in", headers=headers)
            assert response.status_code == 303
            assert response.headers["location"] == "/sign-in"
        clock.advance(settings.session_ttl_seconds - 1)
        assert (await browser.get("/signed-in")).status_code == 200
        clock.advance(1)
        expired = await browser.get("/signed-in")
        assert expired.status_code == 303
        assert expired.headers["location"] == "/sign-in"


async def test_wrong_and_unknown_credentials_have_same_public_error(client_for, submit, query):
    async with client_for() as browser:
        assert (await submit(browser, "/sign-up", "person@example.com")).status_code == 303
        for address in ("person@example.com", "unknown@example.com"):
            response = await submit(browser, "/sign-in", address, "Wrong credential 13!")
            assert response.status_code == 401
            assert '<p class="error" role="alert">The email or password is incorrect.</p>' in response.text
            assert "Wrong credential 13!" not in response.text
            assert _SESSION_COOKIE not in response.cookies
    assert await query("SELECT count(*) FROM auth_sessions") == [(0,)]


async def test_loopback_http_setting_keeps_https_cookies_secure(client_for, submit, settings):
    local = replace(settings, cookie_secure=False)
    async with client_for(scheme="http", auth_settings=local) as browser:
        assert (await submit(browser, "/sign-up", "person@example.com")).status_code == 303
        signed_in = await submit(browser, "/sign-in", "person@example.com")
        assert signed_in.status_code == 303
        cookie = SimpleCookie(signed_in.headers["set-cookie"])["dev_mind_session"]
        assert not cookie["secure"]
        assert cookie["httponly"] and cookie["samesite"] == "lax"
        assert (await browser.get("/signed-in")).status_code == 200
    async with client_for(auth_settings=local) as browser:
        signed_in = await submit(browser, "/sign-in", "person@example.com")
        assert signed_in.status_code == 303
        assert SimpleCookie(signed_in.headers["set-cookie"])[_SESSION_COOKIE]["secure"]
