import os
from typing import Annotated

import httpx
import psycopg
from fastapi import FastAPI, HTTPException
from langchain.messages import HumanMessage
from langchain_ollama import ChatOllama
from ollama import ResponseError
from pydantic import BaseModel, StringConstraints

from auth.routes import router as auth_router

app = FastAPI(title="Dev Mind")
app.include_router(auth_router)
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
