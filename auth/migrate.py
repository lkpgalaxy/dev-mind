import asyncio
import os
import re
from pathlib import Path

from .database import connect

MIGRATIONS = Path(__file__).resolve().parents[1] / "postgres" / "migrations"
_MIGRATION_FILE = re.compile(r"(\d+)_[a-z0-9_]+\.sql", re.ASCII)
_MIGRATION_LOCK = 832849239603604515


async def migrate(database_url: str, directory: Path = MIGRATIONS) -> list[int]:
    migrations = {}
    for path in directory.glob("*.sql"):
        match = _MIGRATION_FILE.fullmatch(path.name)
        if not match or not (version := int(match[1])) or version in migrations:
            raise ValueError(f"Invalid or duplicate migration version in {path.name}")
        migrations[version] = path
    if not migrations:
        raise ValueError(f"No migrations in {directory}")

    applied_now = []
    async with await connect(database_url) as connection:
        await connection.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATION_LOCK,))
        await connection.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_schema_migrations (
                version integer PRIMARY KEY,
                filename text NOT NULL,
                applied_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor = await connection.execute("SELECT version FROM auth_schema_migrations")
        already_applied = {version for (version,) in await cursor.fetchall()}
        for version, path in sorted(migrations.items()):
            if version in already_applied:
                continue
            await connection.execute(path.read_text(encoding="utf-8"), prepare=False)
            await connection.execute(
                "INSERT INTO auth_schema_migrations (version, filename) VALUES (%s, %s)",
                (version, path.name),
            )
            applied_now.append(version)
    return applied_now


def main() -> None:
    database_url = os.getenv("DATABASE_URL")
    if not database_url:
        raise SystemExit("Set DATABASE_URL before running auth migrations.")
    versions = asyncio.run(migrate(database_url))
    if versions:
        print("Applied auth migrations " + ", ".join(map(str, versions)))
    else:
        print("Auth migrations are up to date.")


if __name__ == "__main__":
    main()
