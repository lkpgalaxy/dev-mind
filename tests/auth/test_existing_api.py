from types import SimpleNamespace

import httpx

import main


async def test_existing_chat_contract_without_auth_settings_or_ollama(monkeypatch):
    monkeypatch.delenv("AUTH_CSRF_SECRET", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)

    async def echo(messages):
        return SimpleNamespace(text=f"Echo: {messages[0].content}")

    monkeypatch.setattr(main, "chat_model", SimpleNamespace(ainvoke=echo))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=main.app), base_url="http://127.0.0.1",
    ) as client:
        response = await client.post("/chat", json={"message": "  hello  "})
        assert response.status_code == 200
        assert response.json() == {"answer": "Echo: hello"}
        assert (await client.post("/chat", json={"message": "   "})).status_code == 422
        docs = await client.get("/docs")
        assert docs.status_code == 200 and "Swagger UI" in docs.text

        async def unavailable(_):
            raise ConnectionError("test upstream failure")

        monkeypatch.setattr(main, "chat_model", SimpleNamespace(ainvoke=unavailable))
        response = await client.post("/chat", json={"message": "hello"})
        assert response.status_code == 502
        assert response.json() == {"detail": "Ollama request failed"}


async def test_existing_health_contract_without_auth_settings(monkeypatch, database_url, query):
    monkeypatch.delenv("AUTH_CSRF_SECRET", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=main.app), base_url="http://127.0.0.1",
    ) as client:
        response = await client.get("/health/db")
        assert response.status_code == 503
        assert response.json() == {"detail": "DATABASE_URL is missing"}

        monkeypatch.setenv("DATABASE_URL", "postgresql:///postgres?host=/dev/null")
        response = await client.get("/health/db")
        assert response.status_code == 503
        assert response.json() == {"detail": "PostgreSQL check failed"}

        monkeypatch.setenv("DATABASE_URL", database_url)
        response = await client.get("/health/db")
        assert response.status_code == 503
        assert response.json() == {"detail": "pgvector is missing"}

        await query("CREATE EXTENSION vector")
        [(version,)] = await query("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
        response = await client.get("/health/db")
        assert response.status_code == 200
        assert response.json() == {"pgvector": version}
