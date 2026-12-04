import asyncio
from dataclasses import replace

import pytest

from auth.config import LimitPolicy
from auth.limits import consume_limit


async def test_email_limit_spans_clients_and_resets_without_charging_blocked_source(
    client_for, submit, settings, clock, query, bootstrap,
):
    limited = replace(settings, sign_in_limit=LimitPolicy(2, 20, 60))
    async with (
        client_for(auth_settings=limited) as first,
        client_for("192.0.2.2", auth_settings=limited) as second,
        client_for("192.0.2.3", independent=True, auth_settings=limited) as third,
    ):
        assert (await submit(first, "/sign-up", "Person@example.com")).status_code == 303
        assert (await submit(first, "/sign-in", "Person@example.com", "Wrong password 001")).status_code == 401
        assert (await submit(second, "/sign-in", " PERSON@EXAMPLE.COM ", "Wrong password 002")).status_code == 401
        before = await query(
            "SELECT dimension, identifier, window_ends_at, attempts FROM auth_rate_limits ORDER BY 1, 2"
        )
        blocked = await submit(third, "/sign-in", "person@example.com")
        assert blocked.status_code == 429
        assert blocked.headers["Retry-After"] == "60"
        props = bootstrap(blocked)["props"]
        assert "Too many sign-in attempts." in props["error"]
        assert props["email"] == "person@example.com"
        assert props["csrf_token"]
        assert await query("SELECT count(*) FROM auth_sessions") == [(0,)]
        assert await query(
            "SELECT dimension, identifier, window_ends_at, attempts FROM auth_rate_limits ORDER BY 1, 2"
        ) == before
        assert (await consume_limit(
            settings.database_url, "future-operation", "person@example.com", "192.0.2.3",
            limited.sign_in_limit, clock(),
        )).allowed
        clock.advance(59)
        almost = await submit(third, "/sign-in", "person@example.com")
        assert almost.status_code == 429
        assert almost.headers["Retry-After"] == "1"
        clock.advance(1)
        assert (await submit(third, "/sign-in", "person@example.com")).status_code == 303
        assert await query("SELECT count(*) FROM auth_sessions") == [(1,)]


async def test_source_limit_spans_addresses_and_counts_unknown_accounts(
    client_for, submit, query, settings
):
    limited = replace(settings, sign_in_limit=LimitPolicy(20, 2, 60))
    async with (
        client_for(auth_settings=limited) as first,
        client_for("::ffff:192.0.2.1", independent=True, auth_settings=limited) as second,
    ):
        assert (await submit(first, "/sign-up", "person@example.com")).status_code == 303
        assert (await submit(first, "/sign-in", "person@example.com")).status_code == 303
        assert (await submit(second, "/sign-in", "unknown@example.com")).status_code == 401
        blocked = await submit(second, "/sign-in", "person@example.com")
        assert blocked.status_code == 429
        assert "dev_mind_session" not in blocked.headers.get("set-cookie", "")
        assert await query("SELECT count(*) FROM auth_sessions") == [(1,)]
        assert await query(
            "SELECT identifier, attempts FROM auth_rate_limits WHERE dimension = 'source'"
        ) == [("192.0.2.1", 2)]


async def test_limiter_uses_the_window_when_post_body_finishes(
    client_for, submit, delayed_submit, settings
):
    limited = replace(settings, sign_in_limit=LimitPolicy(1, 1, 60))
    async with client_for(auth_settings=limited) as browser:
        email = "person@example.com"
        assert (await submit(browser, "/sign-up", email)).status_code == 303
        assert (
            await submit(browser, "/sign-in", email, "Wrong credential 13!")
        ).status_code == 401
        assert (await delayed_submit(browser, "/sign-in", email, 60)).status_code == 303


@pytest.mark.parametrize("dimension", ["email", "source"])
async def test_parallel_admission_never_exceeds_either_cap(
    dimension, client_for, submit, settings, query
):
    policy = LimitPolicy(2, 20, 60) if dimension == "email" else LimitPolicy(20, 2, 60)
    limited = replace(settings, sign_in_limit=policy)

    async def request(index):
        source = f"192.0.2.{index + 1}" if dimension == "email" else "192.0.2.1"
        email = "unknown@example.com" if dimension == "email" else f"unknown{index}@example.com"
        async with client_for(source, auth_settings=limited, independent=True) as browser:
            return (await submit(browser, "/sign-in", email)).status_code

    status_codes = await asyncio.gather(*(request(index) for index in range(6)))
    assert sorted(status_codes) == [401, 401, 429, 429, 429, 429]
    assert await query(
        "SELECT attempts FROM auth_rate_limits WHERE dimension = %s", (dimension,)
    ) == [(2,)]
