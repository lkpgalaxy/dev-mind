from dataclasses import replace
from hashlib import sha256
from http.cookies import SimpleCookie

import pytest
from psycopg import OperationalError

from auth import routes


@pytest.mark.parametrize("scheme", ["http", "https"])
async def test_sign_out_revokes_only_presented_session(scheme, client_for, settings, form_token, submit, query):
    local = replace(settings, cookie_secure=False)
    cookie_name = "__Host-dev_mind_session" if scheme == "https" else "dev_mind_session"
    async with (
        client_for(scheme=scheme, auth_settings=local) as browser,
        client_for(scheme=scheme, auth_settings=local) as other,
    ):
        email = "person@example.com"
        assert (await submit(browser, "/sign-up", email)).status_code == 303
        assert (await submit(browser, "/sign-in", email)).status_code == 303
        assert (await submit(other, "/sign-in", email)).status_code == 303
        token = browser.cookies[cookie_name]
        replay = {"Cookie": f"{cookie_name}={token}"}
        csrf_token = await form_token(browser, "/dashboard")

        assert (await browser.get("/sign-out")).status_code == 405
        wrong_purpose = await form_token(browser, "/sign-in")
        rejected = await browser.post("/sign-out", data={"csrf_token": wrong_purpose})
        assert rejected.status_code == 403
        assert rejected.headers["Cache-Control"] == "no-store"
        assert cookie_name not in rejected.cookies
        assert (await browser.get("/dashboard")).status_code == 200

        signed_out = await browser.post("/sign-out", data={"csrf_token": csrf_token})
        assert signed_out.status_code == 303
        assert signed_out.headers["location"] == "/"
        assert signed_out.headers["Cache-Control"] == "no-store"
        cookie = SimpleCookie(signed_out.headers["set-cookie"])[cookie_name]
        assert cookie.value == "" and cookie["max-age"] == "0" and cookie["expires"]
        assert bool(cookie["secure"]) == (scheme == "https")
        assert cookie["httponly"] and cookie["samesite"] == "lax"
        assert cookie["path"] == "/" and not cookie["domain"]
        assert cookie_name not in browser.cookies

        # A repeated request carrying the already-revoked token is idempotent.
        csrf_cookie_name = cookie_name.replace("session", "csrf")
        retry = await browser.post("/sign-out", data={"csrf_token": csrf_token}, headers={
            "Cookie": replay["Cookie"] + f"; {csrf_cookie_name}={browser.cookies[csrf_cookie_name]}",
        })
        assert retry.status_code == 303 and retry.headers["location"] == "/"
        for path in ("/dashboard", "/signed-in"):
            response = await browser.get(path, headers=replay)
            assert response.status_code == 303 and response.headers["location"] == "/sign-in"
            assert not response.content
            assert (await other.get(path)).status_code == 200

        other_digest = sha256(other.cookies[cookie_name].encode("ascii")).digest()
        assert await query("SELECT token_digest FROM auth_sessions") == [(other_digest,)]


async def test_failed_sign_out_preserves_session_and_offers_retry(client_for, form_token, submit, monkeypatch, bootstrap):
    cookie_name = "__Host-dev_mind_session"
    async with client_for() as browser:
        email = "person@example.com"
        assert (await submit(browser, "/sign-up", email)).status_code == 303
        assert (await submit(browser, "/sign-in", email)).status_code == 303
        csrf_token = await form_token(browser, "/dashboard")
        token = browser.cookies[cookie_name]
        revoke_session = routes.revoke_session

        async def fail_after_delete(connection, digest):
            await revoke_session(connection, digest)
            raise OperationalError("test rollback")

        with monkeypatch.context() as patch:
            patch.setattr(routes, "revoke_session", fail_after_delete)
            failed = await browser.post("/sign-out", data={"csrf_token": csrf_token})
        assert failed.status_code == 503 and failed.headers["Cache-Control"] == "no-store"
        assert not failed.headers.get("set-cookie")
        assert browser.cookies[cookie_name] == token
        props = bootstrap(failed)["props"]
        assert "Try again" in props["error"]
        assert props["email"] is None
        assert (await browser.get("/dashboard")).status_code == 200
        retry = await browser.post("/sign-out", data={"csrf_token": props["csrf_token"]})
        assert retry.status_code == 303 and retry.headers["location"] == "/"
        assert (await browser.get("/dashboard")).status_code == 303
