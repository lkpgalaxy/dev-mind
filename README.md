# Dev Mind

FastAPI serves chat through LangChain and a local Ollama model. PostgreSQL provides pgvector, and LangSmith tracing is optional.

## Start PostgreSQL with Compose

For a fresh setup, copy `.env.example` to `.env` and set `POSTGRES_PASSWORD` to a URL-safe password. `DATABASE_URL` uses the same credentials and host port that Compose reads from `.env`.

```bash
docker compose up -d --wait postgres
```

Compose enables pgvector on first initialization and stores the database in the `postgres_data` volume. If a local PostgreSQL instance is using port `5432`, set `POSTGRES_PORT=5433` in `.env` before starting Compose. [pgvector Docker images](https://github.com/pgvector/pgvector#docker)

## Run browser authentication locally

Use Node.js 24 LTS and npm to install the locked frontend dependencies and build the React pages before starting FastAPI.

```bash
npm --prefix frontend ci
npm --prefix frontend run build
```

Rebuild after editing UI code and before packaging releases. Include `frontend/dist/`, including `.vite/manifest.json`, alongside the Python app. FastAPI reads that manifest and serves the generated JavaScript and CSS from the same origin as the pages.

With PostgreSQL running and `.env` configured, sync the Python dependencies and generate a CSRF secret.

```bash
uv sync --locked
uv run --locked python -c 'from secrets import token_urlsafe; print(token_urlsafe(32))'
```

Set `AUTH_CSRF_SECRET` in `.env` to that value. Apply the migrations with the application’s `DATABASE_URL`, then start FastAPI. Apply migrations explicitly before starting a release. The runner applies pending versions transactionally and safely reruns against databases with existing pgvector data.

```bash
uv run --locked --env-file .env python -m auth.migrate
uv run --locked --env-file .env uvicorn main:app --host 127.0.0.1 --reload --no-access-log
```

Open the welcome page at `http://127.0.0.1:8000/` and follow **Create account**. Register with an email and a password of 15–128 Unicode characters. Spaces and Unicode are preserved exactly in passwords. Email lookups ignore case and surrounding whitespace. Registering takes you to sign-in, and successful sign-in takes you to `/dashboard`. The existing `/signed-in` URL displays the same dashboard. **Sign out** on the dashboard ends the current browser session and returns to the welcome page. Sign-up and sign-in require PostgreSQL. To receive recovery email locally, start Mailpit as described below.

### Settings

| Setting | Default | Behavior |
| --- | --- | --- |
| `DATABASE_URL` | Required | PostgreSQL connection string used by auth, migrations, and the database health check. |
| `AUTH_CSRF_SECRET` | Required | Random secret at least 32 bytes long. Use the same value across app workers and instances. Rotating this secret expires forms already open in browsers. |
| `AUTH_COOKIE_SECURE` | `true` | Secure cookies, including the `__Host-` prefix, are always used for HTTPS. Set `false` only for local loopback HTTP at `127.0.0.1`, `localhost`, or `::1`. The local example uses `false`. |
| `AUTH_CSRF_TTL_SECONDS` | `1800` | Lifetime of a browser- and form-bound CSRF token. Expired forms can be entered again. |
| `AUTH_SESSION_TTL_SECONDS` | `86400` | Absolute lifetime of a session. Successful sign-in gives the browser a fresh token. Cookies are host-only, `HttpOnly`, and `SameSite=Lax`. |
| `AUTH_SIGN_IN_EMAIL_LIMIT` | `5` | Maximum sign-in attempts per canonical email during the window. |
| `AUTH_SIGN_IN_SOURCE_LIMIT` | `30` | Maximum sign-in attempts per client IP during the window. |
| `AUTH_SIGN_IN_WINDOW_SECONDS` | `900` | Length of each fixed window, starting at the first admitted attempt. |
| `AUTH_RECOVERY_EMAIL_LIMIT` | `3` | Maximum recovery requests per canonical email during the recovery window. |
| `AUTH_RECOVERY_SOURCE_LIMIT` | `10` | Maximum recovery requests per client IP during the recovery window. |
| `AUTH_RECOVERY_WINDOW_SECONDS` | `900` | Length of each recovery window, starting at the first admitted request. |
| `AUTH_RESET_TOKEN_TTL_SECONDS` | `1800` | Lifetime of a reset link in seconds. The link expires after 30 minutes by default. |
| `PUBLIC_APP_URL` | Required to send links | Public origin used in recovery mail, such as `https://dev-mind.example`. Local loopback HTTP is supported. |

Each valid sign-in submission counts toward both limits, including valid credentials and unknown addresses. If either limit is reached, sign-in returns HTTP 429 with a `Retry-After` header. The counters live in PostgreSQL and apply across browser clients and app instances.

Recovery uses separate PostgreSQL counters for well-formed requests, including unknown addresses. The recovery form displays the same confirmation when a limit is reached or email delivery fails. After a successful password reset, all prior sessions and password reset links for the account stop working.

For a TLS-terminating proxy, serve the public site over HTTPS, keep `AUTH_COOKIE_SECURE=true`, and configure Uvicorn with `--proxy-headers --forwarded-allow-ips` set to the actual trusted proxy addresses or socket. Have the proxy supply the actual HTTP scheme and client IP. Auth uses the request scheme and client address resolved by Uvicorn.

Keep `--no-access-log` in the Uvicorn command because the default server access log includes the query string of reset links. Configure any reverse proxy or managed access logger to record paths without query strings. Keep request bodies, cookies, SMTP credentials, and message content out of logs and tracing. Delivery failures are logged as a generic message.

### Shared auth interfaces for password recovery

- `auth.credentials.normalize_email` supplies the normalized registered address and case-folded lookup key. Use the stored account email when sending recovery mail. `validate_password`, `hash_password`, and `verify_password` preserve the same password policy and Argon2id behavior across flows.
- `auth.forms.FormPage`, `FormField`, `render_form`, and `validate_csrf` supply the shared form layout and browser-bound CSRF checks. Use a distinct form purpose for each action and check the token before rate limiting or applying side effects. `auth.config.get_clock` provides a UTC clock that tests can replace.
- `auth.limits.consume_limit` takes the database URL, an operation name, canonical email, source from `client_source`, a `LimitPolicy`, and the current time. It returns an admission decision with the retry interval. Use distinct operation names for sign-in and recovery.
- Add new tables through the next numbered SQL migration in `postgres/migrations/`. The migration runner records applied versions in `auth_schema_migrations`.
- `auth.database.find_account` reads an account snapshot. `lock_account` acquires its row lock in a caller-owned transaction. Sign-in verifies the password outside that lock, then locks the account and compares the current `credential_version` with the verified snapshot before inserting a session. Session reads require the version to match the account.
- Recovery token issuance must lock and compare the same account version before inserting a token stamped with that version. Schedule mail after committing the token. Password reset must lock the account first, revalidate token status and version under that lock, increment the version with the hash update, consume and invalidate outstanding tokens, and delete existing sessions in the same transaction. Lock the account before touching dependent rows so overlapping issuance and reset serialize.

### Run auth tests

The suite uses the built frontend, real PostgreSQL transactions, disposable databases, and an injected clock. Supply an admin connection string for a dedicated PostgreSQL instance with pgvector available. The tests create unique databases from `template0` and drop those databases on teardown. For example, with Docker Compose and free host port 55432:

```bash
npm --prefix frontend ci
npm --prefix frontend run build
uv sync --locked
(
  set -e
  auth_test_project="dev-mind-auth-test-$$"
  export POSTGRES_USER=dev_mind_test POSTGRES_PASSWORD=local-test-only
  export POSTGRES_DB=dev_mind_test POSTGRES_PORT=55432
  trap 'docker compose -p "$auth_test_project" down --volumes' EXIT
  docker compose -p "$auth_test_project" up -d --wait postgres
  export TEST_POSTGRES_ADMIN_URL=postgresql://dev_mind_test:local-test-only@127.0.0.1:55432/postgres
  uv run --locked pytest -q tests/auth tests/test_mail.py
)
```

### Chat and database health

For chat, start Ollama and use `ollama pull qwen3:4b` to fetch the default chat model. Set `OLLAMA_MODEL` in `.env` to use a different local model. Set `OLLAMA_REASONING=false` if the model lacks thinking support. [LangChain Ollama integration](https://docs.langchain.com/oss/python/integrations/chat/ollama)

Open the API docs at `http://127.0.0.1:8000/docs` or call the endpoints directly.

```bash
curl -fsS http://127.0.0.1:8000/health/db
curl -fsS http://127.0.0.1:8000/chat \
  -H 'Content-Type: application/json' \
  -d '{"message":"What is pgvector in one sentence?"}'
```

### Local SMTP with Mailpit

Start PostgreSQL and the local mail capture service from the repository root.

```bash
docker compose config --quiet
docker compose up -d postgres mailpit
docker compose up -d --wait postgres
docker compose ps postgres mailpit
docker compose port mailpit 1025
docker compose port mailpit 8025
```

The published ports should be `127.0.0.1:1025` for SMTP from the app running on the host and `127.0.0.1:8025` for the [Mailpit inbox](http://127.0.0.1:8025). The local settings in `.env.example` use `SMTP_HOST=127.0.0.1`, `SMTP_PORT=1025`, `SMTP_FROM=dev-mind@example.test`, and `SMTP_SECURITY=plain`, with SMTP authentication unset. [Mailpit Docker documentation](https://mailpit.axllent.org/docs/install/docker/)

Plain SMTP requires a numeric loopback address such as `127.0.0.1` or `::1`.

For a deployment, set `PUBLIC_APP_URL` to the canonical public HTTPS URL. Set `SMTP_HOST`, `SMTP_PORT`, and `SMTP_FROM` to your provider's host, port, and verified sender. Choose `SMTP_SECURITY=starttls` for an SMTP connection upgraded to TLS or `SMTP_SECURITY=tls` for TLS from the start. If the provider requires authentication, set both `SMTP_USERNAME` and `SMTP_PASSWORD` as deployment secrets. `SMTP_TIMEOUT_SECONDS` controls the SMTP socket timeout and defaults to five seconds.

To verify password recovery locally, set `PUBLIC_APP_URL=http://127.0.0.1:8000` in `.env`, apply the auth migrations, and launch the app using the browser-auth instructions above.

1. Register a fresh test address and sign in. Leave the `/dashboard` page open, then open sign-in in a private window and follow **Forgot your password?**
2. Request a reset for an unknown address and for the registered address using the private window. The confirmation should match. In the [Mailpit inbox](http://127.0.0.1:8025), confirm that only the registered address received mail.
3. Request a second link for the registered address. The sample quotas allow two links for the same account and all three requests from the same source within a window. Open the first link from Mailpit, enter an invalid new password, then correct it and submit to complete the reset.
4. Reload the original protected tab and confirm that it returns to sign-in. Reopen the used link and the second link. Both should offer a fresh recovery request. Check that the old password fails and the new one signs in.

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
