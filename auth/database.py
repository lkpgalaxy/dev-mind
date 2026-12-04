from dataclasses import dataclass, field
from datetime import datetime

from psycopg import AsyncConnection

from .credentials import EmailAddress


@dataclass(frozen=True)
class Account:
    id: int
    email: str
    password_hash: str = field(repr=False)
    credential_version: int


async def connect(database_url: str) -> AsyncConnection:
    return await AsyncConnection.connect(database_url, connect_timeout=5)


async def create_account(
    connection: AsyncConnection, email: EmailAddress, password_hash: str
) -> bool:
    cursor = await connection.execute(
        """
        INSERT INTO auth_accounts (email, canonical_email, password_hash)
        VALUES (%s, %s, %s)
        ON CONFLICT (canonical_email) DO NOTHING
        RETURNING id
        """,
        (email.registered, email.canonical, password_hash),
    )
    return await cursor.fetchone() is not None


async def find_account(connection: AsyncConnection, canonical_email: str) -> Account | None:
    cursor = await connection.execute(
        """
        SELECT id, email, password_hash, credential_version
        FROM auth_accounts WHERE canonical_email = %s
        """,
        (canonical_email,),
    )
    row = await cursor.fetchone()
    return Account(*row) if row else None


async def lock_account(connection: AsyncConnection, account_id: int) -> Account | None:
    """Lock the account until the caller commits or rolls back its transaction."""
    cursor = await connection.execute(
        """
        SELECT id, email, password_hash, credential_version
        FROM auth_accounts WHERE id = %s
        FOR UPDATE
        """,
        (account_id,),
    )
    row = await cursor.fetchone()
    return Account(*row) if row else None


async def insert_session(
    connection: AsyncConnection,
    account: Account,
    token_digest: bytes,
    created_at: datetime,
    expires_at: datetime,
) -> None:
    """Insert for the current account snapshot after the caller locks the account."""
    await connection.execute(
        """
        INSERT INTO auth_sessions
            (token_digest, account_id, credential_version, created_at, expires_at)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (token_digest, account.id, account.credential_version, created_at, expires_at),
    )


async def session_email(
    connection: AsyncConnection, token_digest: bytes, now: datetime
) -> str | None:
    cursor = await connection.execute(
        """
        SELECT accounts.email
        FROM auth_sessions AS sessions
        JOIN auth_accounts AS accounts ON accounts.id = sessions.account_id
        WHERE sessions.token_digest = %s AND sessions.expires_at > %s
          AND sessions.credential_version = accounts.credential_version
        """,
        (token_digest, now),
    )
    row = await cursor.fetchone()
    return row[0] if row else None


async def revoke_session(connection: AsyncConnection, token_digest: bytes) -> None:
    await connection.execute("DELETE FROM auth_sessions WHERE token_digest = %s", (token_digest,))


async def insert_reset_token(
    connection: AsyncConnection,
    account: Account,
    token_digest: bytes,
    created_at: datetime,
    expires_at: datetime,
) -> None:
    """Insert for the current account snapshot after the caller locks the account."""
    await connection.execute(
        """
        INSERT INTO auth_password_reset_tokens
            (token_digest, account_id, credential_version, created_at, expires_at)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (token_digest, account.id, account.credential_version, created_at, expires_at),
    )


async def valid_reset_account_id(
    connection: AsyncConnection, token_digest: bytes, now: datetime
) -> int | None:
    cursor = await connection.execute(
        """
        SELECT tokens.account_id
        FROM auth_password_reset_tokens AS tokens
        JOIN auth_accounts AS accounts ON accounts.id = tokens.account_id
        WHERE tokens.token_digest = %s AND tokens.expires_at > %s
          AND tokens.credential_version = accounts.credential_version
        """,
        (token_digest, now),
    )
    row = await cursor.fetchone()
    return row[0] if row else None


async def change_password(
    connection: AsyncConnection, account_id: int, password_hash: str
) -> None:
    """Change credentials and revoke sessions and links within the caller's account lock."""
    await connection.execute(
        """
        UPDATE auth_accounts
        SET password_hash = %s, credential_version = credential_version + 1
        WHERE id = %s
        """,
        (password_hash, account_id),
    )
    await connection.execute("DELETE FROM auth_sessions WHERE account_id = %s", (account_id,))
    await connection.execute(
        "DELETE FROM auth_password_reset_tokens WHERE account_id = %s", (account_id,)
    )
