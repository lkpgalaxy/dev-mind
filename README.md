# Dev Mind

FastAPI serves chat through LangChain and a local Ollama model. PostgreSQL provides pgvector, and LangSmith tracing is optional.

## Start PostgreSQL with Compose

For a fresh setup, copy `.env.example` to `.env` and set `POSTGRES_PASSWORD` to a URL-safe password. `DATABASE_URL` uses the same credentials and host port that Compose reads from `.env`.

```bash
docker compose up -d --wait postgres
```

Compose enables pgvector on first initialization and stores the database in the `postgres_data` volume. If a local PostgreSQL instance is using port `5432`, set `POSTGRES_PORT=5433` in `.env` before starting Compose. [pgvector Docker images](https://github.com/pgvector/pgvector#docker)

## Run locally

With the Ollama server running, use `ollama pull qwen3:4b` to fetch the default chat model. Set `OLLAMA_MODEL` in `.env` to use a different local model. Set `OLLAMA_REASONING=false` if the model lacks thinking support. [LangChain Ollama integration](https://docs.langchain.com/oss/python/integrations/chat/ollama)

```bash
uv sync --locked
uv run --locked --env-file .env uvicorn main:app --reload
```

Open the [API docs](http://127.0.0.1:8000/docs) or call the endpoints directly.

```bash
curl -fsS http://127.0.0.1:8000/health/db
curl -fsS http://127.0.0.1:8000/chat \
  -H 'Content-Type: application/json' \
  -d '{"message":"What is pgvector in one sentence?"}'
```

### PostgreSQL on this machine

The local cluster listens on `127.0.0.1:5432` and stores its data in `~/.local/share/dev-mind/postgres/data`. The `.env` file already contains the local database connection settings.

Run this command to start the server after it stops.

```bash
pg_dir="$HOME/.local/share/dev-mind/postgres"
LD_LIBRARY_PATH="$pg_dir/usr/lib/x86_64-linux-gnu" \
  "$pg_dir/usr/lib/postgresql/16/bin/pg_ctl" -D "$pg_dir/data" \
  -l "$pg_dir/server.log" -o "-h 127.0.0.1 -k '$pg_dir/run'" start
```

### Optional LangSmith tracing

Create an agent and an API key in your LangSmith workspace. In `.env`, set `LANGSMITH_TRACING=true`, `LANGSMITH_API_KEY`, `LANGSMITH_AGENT_ID`, and `LANGSMITH_AGENT_ENVIRONMENT`. Restart the API and send a chat request to generate a trace. [LangSmith tracing setup](https://docs.langchain.com/langsmith/trace-with-langchain)
