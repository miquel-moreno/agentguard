# Status

Updated: 2026-12-08

## Done
- TASK-001 bootstrap — PASS. FastAPI app with `/healthz` and `/readyz`, Alembic baseline, Docker Compose (db unpublished, app on 127.0.0.1), `make verify`, unit and integration tests passing, clean-clone check passing.
- T-003 design docs — architecture, threat model, ADR-001, ADR-002, sources.
- TASK-004 core schema — PASS. Migrations 0002 (core schema, composite tenant FKs) and 0003 (`agentguard_gateway`, `agentguard_executor`, `agentguard_policy_admin` NOLOGIN roles with exact least-privilege grants), idempotent synthetic demo seed.

## In progress
- TASK-005 API key authentication and tenant isolation — implemented, `make verify` green; integration tests pending owner run (`ag-check test 005`). Migration 0004 `api_credentials` (gateway SELECT only), `ag_<prefix>_<secret>` keys stored as SHA-256, operator CLI `python -m agentguard.cli.keys` (issue/revoke, audited), Bearer auth dependencies with identical 401s, `GET /v1/whoami`, tenant/scope-filtered `get_order`.

- TASK-006 deterministic policy evaluator and strict argument validation — implemented, `make verify` green; integration tests pending owner run (`sudo docker compose down -v`, then `ag-check test 006`). Strict JSON parser, `orders.read`/`refund.create` v1 argument models, policy document model, pure evaluator, fail-closed policy loading (`NO_POLICY`, `POLICY_INVALID`, `POLICY_INTEGRITY_ERROR`), facts from `get_order`, `decide()`; demo policy gains the `orders.read` allow rule (new v1 hash).

- TASK-007a action requests, decision persistence and idempotency — implemented, `make verify` green; integration tests pending owner run (`sudo docker compose down -v`, then `ag-check test 007`). RFC 8785 (JCS) canonical JSON implemented in-house for the float-free subset (demo policy hash unchanged: identical bytes for this ASCII, integer-only document). Migration 0005 `action_requests` (decision stored in the request row, no `decisions` table; unique `(tenant_id, agent_id, idempotency_key)`; state-machine/immutability trigger; no DELETE for anyone). `POST /v1/actions` (strict body, Idempotency-Key, X-Correlation-Id, T1: decide → insert → audit; replay 200 without re-evaluation, 409 on a different body, 503 on database errors) and `GET /v1/actions/{id}` (identical 404 outside the agent). Nothing is executed yet.

## Next
- T-007b executor and execution grants (`AUTHORIZED` → `EXECUTING` → final states).
- T-002 CI on GitHub Actions (needs the GitHub repository and a corrected git author email).
- Login DB users per service; a dedicated operator role for key issue/revoke.

## Known follow-ups
- Replace `httpx` test client dependency per Starlette deprecation warning.
- Set `path_separator = os` in `alembic.ini` (Alembic deprecation warning).
- `refunds.action_request_id` still has no FK; add a composite `(tenant_id, action_request_id)` FK to `action_requests` with the executor (T-007b).
- `CLAUDE.md` "Endpoints" lists only the health checks; add `/v1/whoami` and `/v1/actions`.
