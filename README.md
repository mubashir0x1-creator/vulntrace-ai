# VulnTrace AI

VulnTrace AI is an evidence-led vulnerability triage prototype. It parses supported JSON security reports, applies deterministic severity/risk analysis, groups duplicates, stores findings, and provides advisory AI analysis and human-controlled verification.

## One-command Windows setup

1. Extract this ZIP into a new folder (do not overwrite your existing project folder).
2. Open PowerShell in that folder.
3. Run:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

The script creates a Python virtual environment, installs dependencies, asks for the Neon connection string without displaying it, generates a Flask secret, saves both in a local `.env` file, validates the existing Neon schema and records, and starts the app. The `.env` file is excluded from Git.

**The setup is read-only against Neon.** It does not create, alter, delete, import, or overwrite tables or records. It accepts additional unrelated tables such as `playing_with_neon` and validates the six VulnTrace tables used by the application.

## Existing Neon database

This package is designed to connect to an already initialized VulnTrace Neon database. Do not run `migrate_to_postgres.py migrate` against a database that already contains VulnTrace tables. That migration command is only for a genuinely empty target database.

To re-check the connection and schema later:

```powershell
.\.venv\Scripts\python.exe setup_neon.py
```

The validator prints table counts and checks for orphaned report/finding relationships. It never prints usernames, password hashes, or the connection string.

## Manual setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python setup_neon.py
python app.py
```

## AI analysis

The AI layer currently uses an Ollama-compatible `/api/generate` endpoint. For local use, install/start Ollama and pull the configured model. Defaults are:

```powershell
ollama pull qwen2.5:1.5b
ollama serve
```

Set `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, and `OLLAMA_TIMEOUT_SECONDS` in `.env` if your endpoint/model differs. If Ollama is unavailable, deterministic findings and the rest of the app remain available, but AI explanations and AI-assisted verification will be unavailable. A cloud deployment needs a reachable private AI endpoint; `127.0.0.1` on a cloud host refers to that host, not your laptop.

## Security controls included

- Session-bound CSRF protection for POST/PUT/PATCH/DELETE requests.
- Logout uses POST and requires authentication.
- HttpOnly and SameSite=Lax session cookies; Secure cookies when `APP_ENV=production` and HTTPS is used.
- Login and registration rate limits.
- Production startup refuses the in-memory rate-limit store; configure `RATELIMIT_STORAGE_URI` with managed Redis/Valkey.
- Required `VULNTRACE_SECRET_KEY`; generated automatically for local setup.
- 1 MB request upload cap, JSON report parsing, ownership checks on report/finding routes, and a database health endpoint at `/health`.
- PostgreSQL connections require TLS (`sslmode=require`). Normal app requests use a process-local Psycopg connection pool (1 warm minimum connection, up to 5 per worker) instead of opening a new TLS connection for every request. Setup and migration utilities continue to use standalone connections.

## Production deployment requirements

This ZIP prepares and runs the app locally against Neon. It does not deploy the app to a hosting provider or create third-party accounts. Before public production use, configure these provider secrets:

- `VULNTRACE_SECRET_KEY` (unique random secret)
- `APP_ENV=production`
- `NEON_DATABASE_URL`
- `RATELIMIT_STORAGE_URI` (managed Redis/Valkey URL)
- `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `OLLAMA_TIMEOUT_SECONDS` (reachable private inference service)

Use the included `Procfile` with a Python WSGI host. Configure HTTPS and the provider's health check to `GET /health`.

## Payments / monetization

No payment gateway is wired into this codebase. A real payment integration requires a payment-provider account, product/price configuration, webhook secret, and verified webhook handling. Do not accept payments until those pieces are implemented and tested.

## Tests

Run:

```powershell
.\.venv\Scripts\python.exe -m compileall -q .
.\.venv\Scripts\python.exe -m unittest discover -v
```

The tests cover report parsing, deterministic risk scoring, duplicate-key normalization, import limits, the database adapter, migration preflight, CSRF enforcement, and key public routes. GitHub Actions runs the same checks on Python 3.12 for pushes and pull requests to `main`. A passing suite does not replace testing against your actual Neon project and hosting provider.

## Import validation limits

- JSON upload size: 1 MB
- Findings per report: 500
- Title: 300 characters
- Description: 10,000 characters
- Evidence: 20,000 characters
- Asset: 1,000 characters
- New usernames: 3-32 ASCII letters, numbers, `_` or `-`
- New passwords: minimum 12 characters (existing accounts are not affected)
