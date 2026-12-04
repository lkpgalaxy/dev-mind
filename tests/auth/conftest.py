import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from psycopg import AsyncConnection, sql
from psycopg.conninfo import make_conninfo

from auth.config import AuthSettings, get_clock, get_settings
from auth.database import connect
from auth.migrate import migrate
from auth.routes import _welcome_settings, router
from main import app


@dataclass
class TestClock:
    now: datetime = datetime(2026, 1, 1, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += timedelta(seconds=seconds)


@pytest.fixture
async def database_url():
    admin_url = os.getenv("TEST_POSTGRES_ADMIN_URL")
    if not admin_url:
        pytest.skip("Set TEST_POSTGRES_ADMIN_URL to an expressly disposable PostgreSQL instance.")
    name = f"dev_mind_auth_test_{uuid4().hex}"
    identifier = sql.Identifier(name)
    async with await AsyncConnection.connect(admin_url, autocommit=True, connect_timeout=5) as admin:
        await admin.execute(sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(identifier))
        try:
            yield make_conninfo(admin_url, dbname=name)
        finally:
            await admin.execute(sql.SQL("DROP DATABASE {}").format(identifier))


@pytest.fixture
async def settings(database_url):
    await migrate(database_url)
    return AuthSettings(
        database_url=database_url,
        csrf_secret=b"independent test secret for browser forms",
    )


@pytest.fixture
def clock():
    return TestClock()


@pytest.fixture
def client_for(settings, clock):
    app.dependency_overrides.update({
        get_settings: lambda: settings,
        _welcome_settings: lambda: settings,
        get_clock: lambda: clock,
    })
    try:
        def new_client(
            source="192.0.2.1", *, scheme="https", independent=False, auth_settings=settings
        ):
            target = app
            if independent or auth_settings is not settings:
                target = FastAPI()
                target.include_router(router)
                target.dependency_overrides.update(
                    {
                        get_settings: lambda: auth_settings,
                        _welcome_settings: lambda: auth_settings,
                        get_clock: lambda: clock,
                    }
                )
            return httpx.AsyncClient(
                transport=httpx.ASGITransport(app=target, client=(source, 40000)),
                base_url=f"{scheme}://127.0.0.1",
            )
        yield new_client
    finally:
        app.dependency_overrides.pop(get_settings)
        app.dependency_overrides.pop(_welcome_settings)
        app.dependency_overrides.pop(get_clock)


@pytest.fixture
def query(database_url):
    async def run(statement, params=()):
        async with await connect(database_url) as connection:
            cursor = await connection.execute(statement, params)
            return await cursor.fetchall() if cursor.description else []
    return run


@pytest.fixture
def bootstrap():
    def read(response):
        match = re.search(
            r'<script id="dev-mind-bootstrap" type="application/json">(.*?)</script>', response.text, re.S,
        )
        assert match, f"Expected React bootstrap in HTTP {response.status_code} response"
        return json.loads(match[1])
    return read


@pytest.fixture
def form_token(bootstrap):
    async def fetch(client, path):
        response = await client.get(path)
        assert response.status_code == 200
        if path in {"/sign-up", "/sign-in", "/dashboard", "/signed-in"}:
            return bootstrap(response)["props"]["csrf_token"]
        token = re.search(r'name="csrf_token" value="([^"]+)"', response.text)
        assert token
        return token[1]
    return fetch


@pytest.fixture
def submit(form_token):
    async def post(client, path, email, password="A test password 123!"):
        return await client.post(
            path,
            data={"csrf_token": await form_token(client, path), "email": email, "password": password},
        )
    return post


@pytest.fixture
def delayed_submit(form_token, clock):
    async def post(client, path, email, delay, password="A test password 123!"):
        token = await form_token(client, path)
        encoded = urlencode({"csrf_token": token, "email": email, "password": password}).encode()
        split_at = len(encoded) // 2

        async def chunks():
            yield encoded[:split_at]
            clock.advance(delay)
            yield encoded[split_at:]

        return await client.post(
            path, content=chunks(), headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
    return post
