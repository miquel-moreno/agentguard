# Status

Updated: 2026-12-08

Phase status lives in `docs/ROADMAP.md`. Phase 2 (vertical slice) is complete in code with TASK-010; it is done once TASK-010's owner run passes. Phase 3 (security hardening) is in progress: T-011 is done in code, pending its owner run.

## Done
- TASK-001 bootstrap — PASS. FastAPI app with `/healthz` and `/readyz`, Alembic baseline, Docker Compose (db unpublished, app on 127.0.0.1), `make verify`, unit and integration tests passing, clean-clone check passing.
- T-003 design docs — architecture, threat model, ADR-001, ADR-002, sources.
- TASK-004 core schema — PASS. Migrations 0002 (core schema, composite tenant FKs) and 0003 (`agentguard_gateway`, `agentguard_executor`, `agentguard_policy_admin` NOLOGIN roles with exact least-privilege grants), idempotent synthetic demo seed.

## In progress
- TASK-005 API key authentication and tenant isolation — implemented, `make verify` green; integration tests pending owner run (`ag-check test 005`). Migration 0004 `api_credentials` (gateway SELECT only), `ag_<prefix>_<secret>` keys stored as SHA-256, operator CLI `python -m agentguard.cli.keys` (issue/revoke, audited), Bearer auth dependencies with identical 401s, `GET /v1/whoami`, tenant/scope-filtered `get_order`.

- TASK-006 deterministic policy evaluator and strict argument validation — implemented, `make verify` green; integration tests pending owner run (`sudo docker compose down -v`, then `ag-check test 006`). Strict JSON parser, `orders.read`/`refund.create` v1 argument models, policy document model, pure evaluator, fail-closed policy loading (`NO_POLICY`, `POLICY_INVALID`, `POLICY_INTEGRITY_ERROR`), facts from `get_order`, `decide()`; demo policy gains the `orders.read` allow rule (new v1 hash).

- TASK-007a action requests, decision persistence and idempotency — implemented, `make verify` green; integration tests pending owner run (`sudo docker compose down -v`, then `ag-check test 007`). RFC 8785 (JCS) canonical JSON implemented in-house for the float-free subset (demo policy hash unchanged: identical bytes for this ASCII, integer-only document). Migration 0005 `action_requests` (decision stored in the request row, no `decisions` table; unique `(tenant_id, agent_id, idempotency_key)`; state-machine/immutability trigger; no DELETE for anyone). `POST /v1/actions` (strict body, Idempotency-Key, X-Correlation-Id, T1: decide → insert → audit; replay 200 without re-evaluation, 409 on a different body, 503 on database errors) and `GET /v1/actions/{id}` (identical 404 outside the agent). Nothing is executed yet.

- TASK-008 separate executor, execution grants, per-service DB users — implemented, `make verify` green; integration tests pending owner run (`ag-check review 008`, then `sudo docker compose down -v`, then `ag-check test 008`). Migration 0006 (`execution_grants` with guard trigger, refunds → requests FK, `EXECUTING → EXPIRED`, exact grants), `python -m agentguard.cli.db bootstrap-logins` (`gateway_app`, `executor_app`), policy advisory locks, gateway T3 + executor dispatch with conditional `UNKNOWN`, executor service `agentguard.executor.main` (one route, service token, T4 in one transaction). Compose: `migrate` one-shot, `executor` without ports, `backend` internal network. `httpx` moved from dev to runtime dependencies.

- TASK-009 human approvals — implemented, `make verify` green; integration tests pending owner run (`ag-check review 009`, then `sudo docker compose down -v`, then `ag-check test 009`). Migration 0007 `approvals` (one per `require_approval` request, created in T1's transaction; status guard trigger; no free text; backfill of pre-migration `PENDING_APPROVAL` rows with an already expired approval; gateway `UPDATE (status, reviewer_id, decided_at)`, executor `SELECT` only, policy_admin `UPDATE (status)`). `AGENTGUARD_APPROVAL_TTL_SECONDS` (default 900, 60–86400, else the app refuses to start). Reviewer API `GET /v1/approvals`, `GET /v1/approvals/{id}`, `POST …/approve`, `POST …/reject` (T2, same lock order as T3/T4; an approve is executed before the response). T3 caps the grant at the approval deadline; T4 re-checks the approval (expired → `EXPIRED`; missing/not `APPROVED` → `FAILED` integrity error); the executor never changes approvals.

- TASK-010 correlated, append-only audit trail and roadmap — implemented, `make verify` green; integration tests pending owner run (`ag-check review 010`, then `sudo docker compose down -v`, then `ag-check test 010`). Event catalogue and pure chain verifier `agentguard.domain.audit` (15 event types; actor types, exact payload shapes, resulting state; forbidden payload keys; AST test keeps catalogue and emitters in sync both ways). Migration 0008 (`BEFORE UPDATE OR DELETE` row trigger and `BEFORE TRUNCATE` statement trigger on `audit_events`, SQLSTATE 23514 `audit_events_append_only`, binding the owner too; tracing indexes). Operator CLI `python -m agentguard.cli.audit trace --tenant <slug> (--request <id> | --correlation <id>)` (exit 0 / 3 violations / 2 unknown). `X-Correlation-Id` on every gateway response (the action request's id on action and approval-decision routes), correlation id in gateway and executor logs, gateway → executor header. `docs/ROADMAP.md` added.

- TASK-011 (Phase 3) reconciler for stuck requests and overdue approvals — implemented, `make verify` green, no migration; integration tests pending owner run (`ag-check review 011`, then `sudo docker compose down -v`, then `ag-check test 011`). Pure decision `agentguard.domain.reconcile` (cases R1–R6: `UNKNOWN`/`EXECUTING` with an expired `ISSUED` grant and no refund → `EXPIRED` `RECONCILED_NO_EFFECT`; `AUTHORIZED` without a grant → `EXPIRED` `DISPATCH_ABANDONED`; overdue `PENDING` approval → approval and request `EXPIRED` `APPROVAL_DEADLINE_PASSED`; refund without success or grant in the wrong state → anomaly, nothing changes). `agentguard.persistence.reconcile`: one transaction per candidate as `agentguard_gateway` with `lock_timeout = 5s`, lock order policy → request → approval → grant, conditional updates, one audit event (actor `service`/`reconciler`); lock failures → `LOCKED`, state moved → `RACED`. Operator CLI `python -m agentguard.cli.reconcile run [--tenant] [--limit] [--grace-seconds] [--dry-run]` (exit 0 / 3 anomalies / 2 unknown tenant or invalid input / 1 database error). `AGENTGUARD_RECONCILE_GRACE_SECONDS` (default 60, 0–3600). New catalogued payload shape `action.approval_expired` `{request_id, approval_id, reason_code}`. Scheduling is out of scope for v0.1 (operator-run).

## Next (Phase 3, security hardening — see `docs/ROADMAP.md`)
- T-012 revocation CLI (exclusive policy lock is ready in `persistence.locks`) and race tests with pause points (`AGENTGUARD_TEST_HOOKS`).
- T-013 fault-injection matrix and hand-written scenario fixtures.
- Read-only tools (`orders.read`) bypass the executor.
- Then the mandatory independent external audit checkpoint before Phase 4 (T-002 CI on GitHub Actions moves to Phase 4; it needs the GitHub repository and a corrected git author email).
- A dedicated operator role for key issue/revoke and the trace CLI (CLIs use the migration owner today).

## Known follow-ups
- Replace `httpx` test client dependency per Starlette deprecation warning.
- Set `path_separator = os` in `alembic.ini` (Alembic deprecation warning).
- Test pause points (`AGENTGUARD_TEST_HOOKS`) from ADR-002 are not implemented; the TASK-008 race tests use barriers and committed setup instead.
- `orders.read` allow requests are dispatched and end `FAILED UNSUPPORTED_TOOL` (no executor handler); Phase 3 makes read-only tools bypass the executor.
- Audit trail: no hash chain or external anchor yet (v0.2); a database superuser can still disable the append-only triggers.
