import asyncio
from shutil import copyfile

import pytest
from psycopg.errors import UndefinedTable

from auth.migrate import MIGRATIONS, migrate


async def test_migrate_fresh_database_and_concurrent_runners(database_url, query):
    assert await query("SELECT extname FROM pg_extension WHERE extname = 'vector'") == []
    results = await asyncio.gather(migrate(database_url), migrate(database_url))
    assert sorted(results) == [[], [1]]
    assert await migrate(database_url) == []
    assert await query("SELECT version, filename FROM auth_schema_migrations") == [
        (1, "0001_auth.sql")
    ]
    for name in ("auth_accounts", "auth_sessions", "auth_rate_limits"):
        assert await query("SELECT to_regclass(%s)::text", (name,)) == [(name,)]
    assert await query("SELECT extname FROM pg_extension WHERE extname = 'vector'") == []


async def test_migrate_existing_pgvector_preserves_extension_and_sentinel(database_url, query):
    await query("CREATE EXTENSION vector")
    await query("CREATE TABLE existing_vectors (id integer PRIMARY KEY, value vector(2))")
    await query("INSERT INTO existing_vectors VALUES (17, '[1,2]')")
    extension = await query("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
    assert await migrate(database_url) == [1]
    assert await migrate(database_url) == []
    assert await query("SELECT extversion FROM pg_extension WHERE extname = 'vector'") == extension
    assert await query("SELECT id, value::text FROM existing_vectors") == [(17, "[1,2]")]


async def test_failed_migration_rolls_back_and_can_be_retried(database_url, query, tmp_path):
    assert await migrate(database_url) == [1]
    copyfile(MIGRATIONS / "0001_auth.sql", tmp_path / "0001_auth.sql")
    migration = tmp_path / "0002_example.sql"
    migration.write_text(
        "CREATE TABLE next_feature (id integer); SELECT * FROM missing_table;",
        encoding="utf-8",
    )
    with pytest.raises(UndefinedTable):
        await migrate(database_url, tmp_path)
    assert await query("SELECT to_regclass('next_feature')") == [(None,)]
    assert await query("SELECT version FROM auth_schema_migrations") == [(1,)]

    migration.write_text("CREATE TABLE next_feature (id integer);", encoding="utf-8")
    assert await migrate(database_url, tmp_path) == [2]
    assert await migrate(database_url, tmp_path) == []
    assert await query("SELECT version FROM auth_schema_migrations ORDER BY version") == [(1,), (2,)]
