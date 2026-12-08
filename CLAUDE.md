# AgentGuard — agent notes

## Purpose
FastAPI + PostgreSQL modular monolith. Code in `src/agentguard/`, Alembic migrations in
`migrations/`, tests in `tests/unit` (no DB) and `tests/integration` (`@pytest.mark.integration`).

## Verified commands (sandbox-safe)
- `uv sync --frozen` — install exactly what `uv.lock` pins.
- `make verify` — ruff check, ruff format --check, mypy --strict src, pytest -m "not integration".

## Owner-run only (Docker via sudo; agents never run these)
- `make verify-integration`, `make up`, `make down` (all `sudo docker compose …`).

## Endpoints
- `GET /healthz` — liveness, never touches the DB.
- `GET /readyz` — `SELECT 1`; 503 `application/problem+json` when the DB is unreachable.

## Invariants
- No secrets in the repo; `.env` / `.env.local` are never read or committed.
- No `eval`/`exec`; no wildcard CORS; debug off by default.
- No lint/type weakening: no global ignores, no `ignore_errors`, no blanket `noqa`/`type: ignore`.
- `db` publishes no ports; `app` binds 127.0.0.1 only; no bind mounts, privileged,
  host networking or `cap_add` in compose.
- Dependencies change only via `pyproject.toml` + `uv lock`; images stay pinned.

## Working rules
- One task per session.
- No commits, pushes or docker.
- `compose.yaml`, `Dockerfile`, `.dockerignore`, `Makefile`, `pyproject.toml` only via Write/Edit.
- Keep the sandbox-placeholder block at the top of `.gitignore` unchanged.
