import asyncio

from auth import routes
from auth.credentials import hash_password
from auth.database import connect, find_account, lock_account


async def test_credential_change_revokes_old_session_and_prevents_stale_issuance(
    client_for, submit, settings, query, monkeypatch
):
    async with client_for() as existing, client_for("192.0.2.2") as stale:
        email = "person@example.com"
        assert (await submit(existing, "/sign-up", email)).status_code == 303
        assert (await submit(existing, "/sign-in", email)).status_code == 303
        assert (await existing.get("/signed-in")).status_code == 200

        verified = asyncio.Event()
        credential_changed = asyncio.Event()
        original_verify = routes.verify_password
        new_password = "Changed password 456!"
        replacement = await hash_password(new_password)

        async def paused_verify(password, encoded_hash):
            result = await original_verify(password, encoded_hash)
            assert result
            verified.set()
            await asyncio.wait_for(credential_changed.wait(), timeout=5)
            return result

        monkeypatch.setattr(routes, "verify_password", paused_verify)
        async with asyncio.TaskGroup() as group:
            pending = group.create_task(submit(stale, "/sign-in", email))
            await asyncio.wait_for(verified.wait(), timeout=5)
            async with await connect(settings.database_url) as connection:
                account = await find_account(connection, email)
                assert account
                locked = await lock_account(connection, account.id)
                assert locked == account
                await connection.execute(
                    """
                    UPDATE auth_accounts
                    SET password_hash = %s, credential_version = credential_version + 1
                    WHERE id = %s
                    """,
                    (replacement, account.id),
                )
            credential_changed.set()

        rejected = pending.result()
        assert rejected.status_code == 401
        assert "dev_mind_session" not in rejected.headers.get("set-cookie", "")
        assert await query("SELECT credential_version FROM auth_sessions") == [(1,)]
        assert (await existing.get("/signed-in")).headers["location"] == "/sign-in"

        monkeypatch.setattr(routes, "verify_password", original_verify)
        assert (await submit(existing, "/sign-in", email)).status_code == 401
        assert (await submit(existing, "/sign-in", email, new_password)).status_code == 303
        assert (await existing.get("/signed-in")).status_code == 200
