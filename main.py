import logging
import os
from typing import Annotated

import httpx
import psycopg
from fastapi import FastAPI, HTTPException
from langchain.messages import HumanMessage
from langchain_ollama import ChatOllama
from ollama import ResponseError
from pydantic import BaseModel, StringConstraints
from starlette.datastructures import MutableHeaders
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from auth.routes import RESET_HEADERS
from auth.routes import router as auth_router
from auth.ui import frontend_assets

logger = logging.getLogger(__name__)


class ResetResponseProtection:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"].rstrip("/") != "/reset-password":
            await self.app(scope, receive, send)
            return

        started = False

        async def protected_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).update(RESET_HEADERS)
                started = True
            await send(message)

        try:
            await self.app(scope, receive, protected_send)
        except Exception:
            logger.error("Password reset request failed")
            if started:
                raise RuntimeError("Password reset response failed") from None
            response = PlainTextResponse(
                "Password reset is temporarily unavailable", status_code=500, headers=RESET_HEADERS,
            )
            await response(scope, receive, send)


app = FastAPI(title="Dev Mind")
app.add_middleware(ResetResponseProtection)
app.include_router(auth_router)
app.mount("/ui/assets", frontend_assets(), name="frontend-assets")
chat_model = ChatOllama(
    base_url=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
    model=os.getenv("OLLAMA_MODEL", "qwen3:4b"),
    reasoning=os.getenv("OLLAMA_REASONING", "false").lower() == "true",
    client_kwargs={"timeout": 120.0},
)


class ChatRequest(BaseModel):
    message: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class ChatResponse(BaseModel):
    answer: str


@app.post("/chat")
async def chat(request: ChatRequest) -> ChatResponse:
    try:
        reply = await chat_model.ainvoke([HumanMessage(content=request.message)])
    except (ConnectionError, httpx.RequestError, ResponseError) as exc:
        raise HTTPException(status_code=502, detail="Ollama request failed") from exc
    return ChatResponse(answer=reply.text)


@app.get("/health/db")
async def database_health() -> dict[str, str]:
    database_url = os.getenv("DATABASE_URL")
    if not database_url:
        raise HTTPException(status_code=503, detail="DATABASE_URL is missing")

    try:
        async with await psycopg.AsyncConnection.connect(
            database_url, connect_timeout=5
        ) as connection:
            cursor = await connection.execute(
                "SELECT extversion FROM pg_extension WHERE extname = 'vector'"
            )
            extension = await cursor.fetchone()
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="PostgreSQL check failed") from exc

    if extension is None:
        raise HTTPException(status_code=503, detail="pgvector is missing")
    return {"pgvector": extension[0]}
