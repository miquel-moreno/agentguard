# AgentGuard — agent notes

## Purpose
FastAPI + PostgreSQL modular monolith. Code in `src/agentguard/`, Alembic migrations in
`migrations/`, tests in `tests/unit` (no DB) and `tests/integration` (`@pytest.mark.integration`).

## Verified commands (sandbox-safe)
- `uv sync --frozen` — install exactly what `uv.lock` pins.
- `make verify` — ruff check, ruff format --check, mypy --strict src, pytest -m "not integration".

## Owner-run only (Docker via sudo; agents never run these)
- `make verify-integration`, `make up`, `make down` (all `sudo docker compose …`).
- Operator CLIs run in the one-shot `migrate` container (admin URL):
  `sudo docker compose run --rm migrate python -m agentguard.seed`,
  `sudo docker compose run --rm migrate python -m agentguard.cli.keys issue --tenant acme --agent support-bot`,
  reviewer key: `sudo docker compose run --rm migrate python -m agentguard.cli.keys issue --tenant acme --reviewer reviewer-alice`,
  `sudo docker compose run --rm migrate python -m agentguard.cli.db bootstrap-logins`,
  audit trace (read-only; exit 0 ok, 3 violations, 2 unknown):
  `sudo docker compose run --rm migrate python -m agentguard.cli.audit trace --tenant acme --request <uuid>`
  (or `--correlation <uuid>`),
  reconciler (one pass, never creates an effect; exit 0 ok, 3 anomalies, 2 invalid/unknown tenant):
  `sudo docker compose run --rm migrate python -m agentguard.cli.reconcile run [--tenant acme] [--limit N] [--grace-seconds S] [--dry-run]`,
  revocation (as `agentguard_policy_admin`; exit 0 done, 4 nothing to revoke, 2 unknown target/invalid,
  1 database error or lock timeout; reason codes OPERATOR_REQUEST | SECURITY_INCIDENT | POLICY_ERROR | CUSTOMER_REQUEST):
  `sudo docker compose run --rm migrate python -m agentguard.cli.revoke policy --tenant acme --version <uuid> --reason-code SECURITY_INCIDENT --operator alice [--dry-run]`,
  `sudo docker compose run --rm migrate python -m agentguard.cli.revoke action --tenant acme --request <uuid> --reason-code CUSTOMER_REQUEST --operator alice [--dry-run]`.

## Services and settings
- `app` (gateway, `agentguard.main:create_app`) connects as `gateway_app`; `executor`
  (`agentguard.executor.main:create_app`, port 8001, not published) as `executor_app`.
  Both run via `python -m agentguard.serve gateway|executor` (shared dict log config,
  Uvicorn access log off, own access line; never the `uvicorn` CLI). `docs/LOGGING.md`.
- `AGENTGUARD_DATABASE_URL` = the service's own login; `AGENTGUARD_ADMIN_DATABASE_URL` =
  migration owner (migrations, seed, CLIs). `AGENTGUARD_EXECUTOR_TOKEN` (≥ 32 chars) is
  required by both services; `AGENTGUARD_GATEWAY_DB_PASSWORD` / `AGENTGUARD_EXECUTOR_DB_PASSWORD`
  by `bootstrap-logins`. `AGENTGUARD_APPROVAL_TTL_SECONDS` (default 900, 60–86400, else
  startup fails) is an approval's deadline for the effect to commit. `AGENTGUARD_RECONCILE_GRACE_SECONDS`
(default 60, 0–3600, else settings fail) is the reconciler's grace after a grant expiry or an
undispatched `AUTHORIZED` request. `AGENTGUARD_ENV` (`dev` | `test` | `prod`, default `dev`);
`AGENTGUARD_TEST_HOOKS=1` (pause points, `agentguard.testing.hooks`) only with `AGENTGUARD_ENV=test`,
else the gateway, executor and every CLI refuse to start; integration tests set both via monkeypatch.
`AGENTGUARD_DEBUG=true` only with an explicit `AGENTGUARD_ENV=dev|test`, else both apps refuse to start.
No secret defaults in code; fake dev defaults only in `compose.yaml`.

## Endpoints
- `GET /healthz` — liveness, never touches the DB.
- `GET /readyz` — `SELECT 1`; 503 `application/problem+json` when the DB is unreachable.
- `GET /v1/whoami` — the authenticated principal.
- `POST /v1/actions` (Idempotency-Key) — decide, persist; a new `allow` is executed before
  the response (final state reported); `require_approval` creates a PENDING approval in the
  same transaction; `GET /v1/actions/{id}` (never a result).
- Read-only tools (`orders.read`; `read_only` in `TOOL_SPECS` and `tool_definitions`, 0010):
  a new `allow` is served by the gateway in transaction R (no grant, no executor) and the
  body adds `"result": {id, status, currency, total_minor, refunded_minor}`; `null` when
  nothing was served. A replay (200) returns the stored state only, `result` always `null`,
  nothing read or written (H01, TASK-014); fresh data needs a new key. Results are never
  persisted, logged or audited (`action.read_served` is `{request_id, reason_code}`).
  No `require_approval` rule for a read-only tool (B03: invalid policy, T1 `POLICY_INVALID`).
- Reviewer keys only (agent keys → 403): `GET /v1/approvals?status=&limit=&after=`,
  `GET /v1/approvals/{id}` (arguments = stored canonical form), `POST /v1/approvals/{id}/approve`
  (T2, then executed before the response) and `/reject` (body empty or `{}`). Other tenant,
  unknown id or tool not permitted → identical 404.
- Executor only: `POST /internal/v1/executions` `{"grant_id"}` with the service token.
- Every response carries `X-Correlation-Id` (the action request's id on action routes and
  approval decisions, else the inbound or a generated one); logs carry it too.

## Invariants
- No secrets in the repo; `.env` / `.env.local` are never read or committed.
- `audit_events` is append-only (0008 triggers, owner included); every `event_type` is in
  `agentguard.domain.audit.CATALOGUE`; no argument values, keys or tokens in payloads or logs;
  every payload value has its shape (`validate_payload_values`).
- Logs: fixed text + `type(exc).__name__` only (no `exc_info`, `.exception`, exception text;
  AST-tested); never raw path, query, headers or body. Errors: fixed problem+json only.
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
