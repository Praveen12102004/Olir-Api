# PDFOLIR — Backend API Service (`pdf-api`)

FastAPI modular monolith, isolated PDF processing worker dispatcher, Alembic schema migrations (`app` schema), Partner B2B API gateway, and admin/advertising telemetry APIs.

## Quickstart

### 1. Provision PostgreSQL Database & Least-Privilege Roles

Run [database/init.sql](database/init.sql) once as `postgres` on both your primary database (`PDF`) and isolated test database (`PDF_test`):

```powershell
psql -h localhost -p 5433 -U postgres -d PDF `
  -v migrator_password="<STRONG_MIGRATOR_PASSWORD>" `
  -v app_password="<STRONG_APP_PASSWORD>" `
  -f database/init.sql
```

### 2. Configure Environment & Run Migrations

```powershell
Copy-Item .env.example .env
# Populate real secrets in .env (NEVER commit .env)

.\.venv\Scripts\alembic.exe upgrade head
```

### 3. Start Local API Server

```powershell
.\.venv\Scripts\uvicorn.exe app.main:create_app --factory --host :: --port 8000
```

Readiness checks:
- `GET /health/live`
- `GET /health/ready`

## Standalone Deployment & Separated UI Configuration

When hosted independently from the UI repository (`frontend`):

- Set `FRONTEND_APP_URL` to the exact UI origin (e.g. `https://app.yourdomain.com`).
- Set `ALLOWED_ORIGINS` to a JSON array or comma-separated list of permitted UI origins (no `*` wildcard).
- For **separate HTTPS domains** (e.g. UI on `https://app.example.com` and API on `https://api.example.com`), configure:
  - `COOKIE_SAMESITE=none`
  - `COOKIE_SECURE=true`
  - Optional `COOKIE_DOMAIN=` (leave blank for host-only cookies, or set `.yourdomain.com` for shared subdomains)
- The API returns `X-CSRF-Token` on `/api/v1/auth/login` and `/api/v1/auth/me` (exposed via CORS `Access-Control-Expose-Headers`) and enforces session-bound HMAC verification on mutating calls.

## Quality Checks

```powershell
.\.venv\Scripts\ruff.exe format --check app tests
.\.venv\Scripts\ruff.exe check app tests
.\.venv\Scripts\mypy.exe app tests
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe -m pytest -v
```
