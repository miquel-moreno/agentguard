# Architecture

Status: accepted for v0.1 (2026-12-08). Decisions with alternatives live in `adr/`.

## Purpose
AgentGuard sits between an AI agent and the tools that cause real-world effects. The agent may only *propose* a structured action; AgentGuard authenticates the caller, validates the request, applies a deterministic policy, optionally obtains a human approval, and only then lets a protected executor perform the effect. Every step is recorded.

Demo domain: customer-support refunds on synthetic orders. No real money, customers or payment providers.

## Components

```mermaid
flowchart LR
  subgraph untrusted[Untrusted]
    A[Agent / LLM]
  end
  subgraph trusted[Trusted within the threat model]
    G[gateway] --> DB[(PostgreSQL)]
    G -->|grant_id + service token| X[executor]
    X --> DB
  end
  R[Reviewer] -->|reviewer credential| G
  O[Owner / operator CLI] -->|policy_admin role| DB
  A -->|agent API key| G
```

| Component | Responsibility | Credentials it holds |
|---|---|---|
| gateway (FastAPI) | AuthN, tenant resolution, schema validation, policy decision, approvals, grant issuance, audit, reconciliation | login `gateway_app` (member of `agentguard_gateway`), service token to call the executor |
| executor (`agentguard.executor.main`) | Performs the effect in one transaction after independently re-checking the authorization and business state | login `executor_app` (member of `agentguard_executor`), the same service token to check callers |
| PostgreSQL | Source of truth; enforces immutability, uniqueness and role privileges | — |
| operator CLI | Minimal admin actions in v0.1: service logins (`agentguard.cli.db bootstrap-logins`), API key issue/revoke (`agentguard.cli.keys`), policy/action revocation (T-012) | the migration owner's connection (`AGENTGUARD_ADMIN_DATABASE_URL`); `agentguard_policy_admin` for revocation later; a dedicated operator role is a follow-up |

The gateway and executor share one codebase and image (modular monolith) but run as separate processes with separate database logins (`AGENTGUARD_DATABASE_URL` is each service's own login; migrations, seed and operator CLIs use `AGENTGUARD_ADMIN_DATABASE_URL`). The executor publishes no port and sits only on the internal Compose network `backend` (`internal: true`); only the gateway also joins `frontend` to publish `127.0.0.1:8000`. The executor's protection is its service token (checked with `hmac.compare_digest`, the app refuses to start without one of at least 32 characters) plus the validity of the grant it is given; the network isolation is defence in depth and is not relied on.

Executor API: `POST /internal/v1/executions` with exactly `{"grant_id": "<uuid>"}` and `Authorization: Bearer <AGENTGUARD_EXECUTOR_TOKEN>`; 200 `{grant_id, request_id, state, reason_code}` when T4 decided an outcome, 409 `GRANT_NOT_USABLE` when it refused (unknown, used or expired grant, request not `EXECUTING`; nothing changed), 401 for any token failure (one identical body), 400 for any other body, 503 on database errors. No other routes, no OpenAPI/docs.

## Code layout (target)
```
src/agentguard/
  api/          HTTP routers (agent, reviewer, health)
  domain/       pure logic: canonicalisation, fingerprints, policy evaluator, state machine
  auth/         API key format, hashing, FastAPI authentication dependencies
  persistence/  SQLAlchemy models, repositories, transactions
  executor/     executor service entrypoint and refund handler
  cli/          operator commands
```
Pure domain code has no I/O and is unit-tested without a database.

## Request lifecycle
1. **Receive** (`POST /v1/actions`): principal and tenant come from the credential, never from the body. Tool must be registered; arguments are validated against a strict schema (unknown fields rejected, money as integer minor units plus ISO currency, no floats). Idempotency key is checked.
2. **Decide**: the published policy version for the tenant is evaluated → `DENIED`, `PENDING_APPROVAL` or `AUTHORIZED`, with a reason code, policy version id and hash. The request and its decision are inserted as one `action_requests` row, together with an `action.requested` audit event, in one transaction (T1). Implemented in TASK-007a as `POST /v1/actions` / `GET /v1/actions/{id}`. Since TASK-008 a new `AUTHORIZED` request is executed before the response (steps 4–6), which reports the resulting state; an idempotent replay never re-dispatches.
3. **Approve** (if required): an authenticated reviewer of the same tenant, authorised for the tool and not the requester, approves or rejects. Single conditional transition.
4. **Issue grant** (T3, gateway, own transaction after T1 committed): shared policy lock → lock the request (still `AUTHORIZED`, effect `allow`) → policy still `published` (else the request becomes `REVOKED`) → insert a single-use grant (`expires_at = clock_timestamp() + 30 s`, fingerprint = the request's `args_fingerprint`) → request `EXECUTING` → audit `action.grant_issued`. Then the gateway sends the executor only the grant id.
5. **Execute** (T4, one transaction in the executor): read the grant unlocked to find its request, then lock policy (shared) → request → grant → order; with `clock_timestamp()` after the locks: grant `ISSUED` and unexpired, request `EXECUTING` with effect `allow`, fingerprint recomputed from the stored row equal to both stored fingerprints, policy still `published`, order in the tenant with the same currency and enough refundable balance (conditional `UPDATE orders … WHERE refunded_minor + amount <= total_minor`). Success: refund row, grant `CONSUMED`, request `SUCCEEDED`, audit `action.executed`. Every other outcome commits its state change and audit event (`action.expired`, `action.revoked`, `action.integrity_error`, `action.failed`; grant `EXPIRED`) and no effect. A refused call (used/expired/unknown grant, request not `EXECUTING`) changes nothing but an `action.execution_refused` audit event.
6. **Report / reconcile**: the gateway returns the resulting state (`SUCCEEDED`, `FAILED`, `EXPIRED`, `REVOKED` or `UNKNOWN`). A timeout, connection error or any non-200 answer becomes a conditional `EXECUTING → UNKNOWN` (zero rows → the final state T4 already committed is kept and reported) with audit `action.outcome_unknown`; no retry. Reconciliation of `UNKNOWN` is T-011.

See ADR-002 for the exact checks, locks and transactions.

## State machine
```
RECEIVED → DENIED | PENDING_APPROVAL | AUTHORIZED
PENDING_APPROVAL → AUTHORIZED | REJECTED | EXPIRED | REVOKED
AUTHORIZED → EXECUTING | EXPIRED | REVOKED
EXECUTING → SUCCEEDED | FAILED | EXPIRED | REVOKED | UNKNOWN
UNKNOWN → SUCCEEDED | FAILED | EXPIRED        (reconciliation only)
```
`EXECUTING → EXPIRED` (0006): the grant expired before T4 committed. `FAILED` means a confirmed rejection without effect (insufficient refundable balance, currency mismatch, missing order, integrity error, a tool without an executor handler such as `orders.read`). Transitions are conditional updates and are also enforced by a database trigger (`trg_action_requests_guard`, migration 0005, function replaced by 0006).

Execution grants (`execution_grants`, 0006): `ISSUED → CONSUMED` (T4 applied the effect) or `ISSUED → EXPIRED` (expired, or T4 concluded without effect); nothing else, enforced by `trg_execution_grants_guard`, which also keeps every column but `status`/`consumed_at` immutable. A grant is `CONSUMED` iff its request is `SUCCEEDED`. `RECEIVED` is never stored: the decision is made before the insert, so a row starts directly in the state its decision leads to (`deny` → `DENIED`, `require_approval` → `PENDING_APPROVAL`, `allow` → `AUTHORIZED`), which the same trigger checks on insert.

## Data model (initial)
`tenants`, `agent_principals`, `reviewer_principals`, `api_credentials`, `agent_subject_scopes`, `tool_definitions`, `policy_versions`, `action_requests`, `approvals`, `execution_grants`, `audit_events`, `orders`, `refunds`.

There is no separate `decisions` table: the decision (`effect`, `reason_code`, `rule_id`, `policy_version_id`, `policy_sha256`, `decided_at`) is stored in the `action_requests` row it belongs to, written in the same insert. A request therefore never exists without its decision, and a decision can neither be replaced nor re-evaluated later.

`action_requests` (0005) holds one row per submitted tool call: `id` (generated by the application, because it is part of the fingerprint), tenant and agent (composite FK), `tool_id`/`tool_version` (FK to `tool_definitions`), `resource_id`, `args_canonical` (the exact RFC 8785 text of the normalized arguments), `args_fingerprint`, `request_hash`, `idempotency_key` (`^[A-Za-z0-9_-]{1,128}$`), `correlation_id`, `state`, the decision columns, and `created_at`/`updated_at`. A BEFORE INSERT/UPDATE trigger enforces the initial state, the state machine, and that nothing but `state`/`updated_at` ever changes — also for the table owner, on top of the column privileges. Nobody has `DELETE`.

Canonical JSON is RFC 8785 (JCS), implemented in `agentguard.domain.canonical` for a float-free subset: members sorted by UTF-16 code units, JCS string escaping, raw UTF-8 output, integers as decimal within ±(2**53 − 1). Floats, unsafe integers and unpaired surrogates have no canonical form and are refused. It is used for policy document hashes, `args_canonical`, `request_hash` = SHA-256 of JCS `{tool_id, tool_version, args}` (idempotency comparison) and `args_fingerprint` = SHA-256 of JCS `{tenant_id, principal_id, tool_id, tool_version, resource_id, args, request_id, policy_version_id}` (ADR-002). `args` are the validated arguments in their model's JSON form (for example UUIDs in lower case), so equivalent spellings of one request hash the same.

`api_credentials` (0004) holds one row per issued API key: `key_prefix` (unique, public lookup handle) and `key_hash` = SHA-256 of the full key (`ag_<prefix>_<secret>`, 256-bit random secret). The plaintext key is shown once at issuance and never stored. Exactly one of `agent_id` / `reviewer_id` is set, matching `principal_type`, through composite `(tenant_id, …)` foreign keys. `revoked_at` disables the key. Requests authenticate with `Authorization: Bearer <key>`; the principal and tenant come only from the matching credential row, and every authentication failure returns the same 401 body.

`execution_grants` (0006): `id` (the only thing the executor receives), tenant + request (composite FK to `action_requests`, unique per request), `fingerprint` (lower-case hex), `status` (`ISSUED`/`CONSUMED`/`EXPIRED`), `issued_at`, `expires_at` (> `issued_at`), `consumed_at` (set iff `CONSUMED`). `refunds` has a composite FK `(tenant_id, action_request_id)` → `action_requests` since 0006.

Key constraints: unique `(tenant_id, agent_id, idempotency_key)` on `action_requests`; unique `refunds.action_request_id`; unique `execution_grants.action_request_id`; `CHECK (refunded_minor <= total_minor)`; composite foreign keys carry `tenant_id`.

Policy advisory locks (`agentguard.persistence.locks`): `pg_advisory_xact_lock_shared` / `pg_advisory_xact_lock` on `(0x41475056, first 32 bits of the policy version id)`, shared in T3/T4 (and T2 later), exclusive in revocation. Lock order everywhere: policy lock → `action_requests` row → `execution_grants` row → `orders` row. Service logins set `lock_timeout = 5s`.

## Database roles
The application roles are `NOLOGIN` group roles created by migration 0003 (grants on `api_credentials` added by 0004, `action_requests` by 0005, `execution_grants`/`refunds` by 0006). The services connect as login users that inherit from them, created or updated idempotently by `python -m agentguard.cli.db bootstrap-logins` (run as the migration owner): `gateway_app` → `agentguard_gateway`, `executor_app` → `agentguard_executor`, `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION`, passwords from `AGENTGUARD_GATEWAY_DB_PASSWORD` / `AGENTGUARD_EXECUTOR_DB_PASSWORD` (required; hashed client-side to SCRAM-SHA-256, never printed or logged).

| Role | Can | Cannot |
|---|---|---|
| `migrator` | DDL (migrations only) | Used by any running service |
| `agentguard_gateway` | Read identity/tools/policies/orders/grants/refunds and `api_credentials` (SELECT only); insert requests (with their decision), approvals, grants, audit; update only state/status columns (`action_requests`: `state`, `updated_at`; `execution_grants`: `status`) | Update orders, insert refunds, write `api_credentials`, change request or grant content, delete anything, update or delete audit events, update policy status |
| `agentguard_executor` | Read requests, approvals, grants, policies, orders, refunds; update grant `status`/`consumed_at`, request state (`state`, `updated_at`), `orders.refunded_minor`; insert refunds and audit | Change policies, approvals, request or grant content; insert or delete requests or grants; read `api_credentials` |
| `agentguard_policy_admin` | Update `policy_versions.status`; read requests and update their `state`/`updated_at` (revocation); insert audit | Anything effectful; insert, change or delete requests; read `api_credentials` |

Grants not yet in place for tables that arrive later (approvals, grants) are added by the migration that creates each table; `action_requests` grants come with 0005. Immutable request content (arguments, fingerprint, policy version) is protected by column-level privileges.

## Guarantees and non-guarantees
- At most one application of the local transactional effect per authorization; exactly one if the executor transaction commits.
- No exactly-once guarantee for external systems. Future external tools need provider idempotency or explicit reconciliation; `UNKNOWN` stays `UNKNOWN` until verified.
- No authorization bypass by the agent within the threat model in `THREAT_MODEL.md`. A compromised gateway, executor, database or host is out of scope.

## Out of scope for v0.1
Policy publication API, simulation and diff (v0.2), web UI, MCP proxy, arbitrary HTTP/SQL/shell tools, real payments, SSO, Kubernetes, queues.
