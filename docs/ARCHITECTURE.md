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
  O[Owner / operator CLI] -->|SET LOCAL ROLE per CLI| DB
  A -->|agent API key| G
```

| Component | Responsibility | Credentials it holds |
|---|---|---|
| gateway (FastAPI) | AuthN, tenant resolution, schema validation, policy decision, approvals, grant issuance, audit | login `gateway_app` (member of `agentguard_gateway`), service token to call the executor |
| executor (`agentguard.executor.main`) | Performs the effect in one transaction after independently re-checking the authorization and business state | login `executor_app` (member of `agentguard_executor`), the same service token to check callers |
| PostgreSQL | Source of truth; enforces immutability, uniqueness and role privileges | — |
| operator CLI | Minimal admin actions in v0.1: service logins (`agentguard.cli.db bootstrap-logins`), API key issue/revoke (`agentguard.cli.keys`), audit trace (`agentguard.cli.audit trace`, read-only), reconciliation (`agentguard.cli.reconcile run`, TASK-011), policy/action revocation (`agentguard.cli.revoke`, TASK-012); v0.2: the console's accounts (`agentguard.cli.accounts create \| disable \| reset \| purge`, TASK-041), in the `console-admin` container | the migration owner's connection (`AGENTGUARD_ADMIN_DATABASE_URL`); every CLI transaction except bootstrap-logins (and migrations, seed) starts with `SET LOCAL ROLE` to its operator role (TASK-020, table under "Database roles"); separate operator logins are a production follow-up |

The gateway and executor share one codebase and image (modular monolith) but run as separate processes with separate database logins (`AGENTGUARD_DATABASE_URL` is each service's own login; migrations, seed and operator CLIs use `AGENTGUARD_ADMIN_DATABASE_URL`). The executor publishes no port and sits only on the internal Compose network `backend` (`internal: true`); of the two, only the gateway also joins `frontend` to publish `127.0.0.1:8000` (and `console-gw`, for the v0.2 console). The executor's protection is its service token (checked with `hmac.compare_digest`, the app refuses to start without one of at least 32 characters) plus the validity of the grant it is given; the network isolation is defence in depth and is not relied on. In the demo profile (`compose.demo.yaml`, TASK-020) the agent runs in `agent-sandbox`, the only other member of `frontend`: it reaches the gateway and nothing on `backend` (`docs/DEMO.md`).

Reviewer API (gateway, reviewer API keys only; agent keys get 403, missing/invalid keys 401):
- `GET /v1/approvals?status=PENDING&limit=20&after=<approval id>`: the reviewer's tenant and permitted tools (`reviewer_tool_permissions`) only, oldest first, keyset pagination by `(created_at, id)` (`next_cursor` is the next page's `after`), `limit` 1–100 (default 20), `status` default `PENDING`; a `PENDING` approval past its deadline is not listed.
- `GET /v1/approvals/{id}`: `{id, status, created_at, expires_at, request: {id, state, tool, version, arguments, agent: {id, name}, decision: {reason_code, rule_id, policy_version_id}}}`. `arguments` are parsed from the stored `args_canonical`, i.e. exactly what the executor will read and fingerprint.
- `POST /v1/approvals/{id}/approve` and `/reject`: body empty or `{}` (anything else 400), optional `X-Correlation-Id`. 200 `{approval_id, approval_status, request_id, state, reason_code}`; an approve is executed before the response (T3 + executor), so `state` is the final state (`SUCCEEDED`, `FAILED`, `EXPIRED`, `REVOKED`, `UNKNOWN`). 409 problem with `code` `APPROVAL_NOT_PENDING` (nothing changed), `APPROVAL_EXPIRED` or `POLICY_REVOKED` (both committed), plus the current `approval_status` and `state`.
- Another tenant's approval, an unknown or malformed id, and an approval for a tool the reviewer may not review: one identical 404. Reviewers cannot attach free text.

Correlation (TASK-010): every gateway response, errors included, carries `X-Correlation-Id`: the action request's stored correlation id on `POST`/`GET /v1/actions` and on approval decisions (also on their 409s), otherwise the inbound header if it is exactly one hyphenated UUID, else a generated UUID4 (an invalid inbound value is never echoed). A pure ASGI middleware (`agentguard.asgi`, bound to the API's errors in `agentguard.api.correlation`) sets it and keeps the id in a context variable that the gateway's and executor's log lines carry (`[correlation_id=…]` prefix, `record.correlation_id`); an exception escaping a route becomes a fixed 500 problem+json (`INTERNAL_ERROR`) that still carries the header.

Logging and errors (TASK-018, audit finding M02; details in [`LOGGING.md`](LOGGING.md)): both services start through `python -m agentguard.serve` with one dict log configuration and Uvicorn's access log off. That middleware is the outermost layer of both apps (`GuardedFastAPI`, which drops Starlette's `ServerErrorMiddleware`): it never re-raises, logs an unhandled exception as one fixed line with its type name, and writes one access line per request (method, route template, status, duration, correlation id; never the raw path, query, headers or body). 404/405/422 from the framework are fixed problem+json bodies (405 keeps `Allow`). Debug is refused outside an explicit `AGENTGUARD_ENV=dev|test`. The gateway sends the request's correlation id to the executor as `X-Correlation-Id`; the executor logs it and decides from the grant alone.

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
  console/      reviewer console (v0.2, in progress): pages, templates, static files
  testing/      pause points for deterministic race tests (inert unless env=test + hooks)
```
Pure domain code has no I/O and is unit-tested without a database.

## Request lifecycle
1. **Receive** (`POST /v1/actions`): principal and tenant come from the credential, never from the body. Tool must be registered; arguments are validated against a strict schema (unknown fields rejected, money as integer minor units plus ISO currency, no floats). Idempotency key is checked.
2. **Decide**: for `refund.create`, after the policy is loaded under its shared lock, T1 takes the order's exclusive advisory lock and reads the order's cumulative amount (refunded + other in-flight `refund.create` requests in `PENDING_APPROVAL`/`AUTHORIZED`/`EXECUTING`/`UNKNOWN`), adds this request's amount, and the thresholds compare that sum (TASK-017, PO decision C4 = B; ADR-001, ADR-002 "Cumulative limit"); it is stored in `action_requests.cumulative_minor` (0012, immutable). T1 thus counts every existing reservation and refund on the order (all of `orders.refunded_minor` + every in-flight reservation + its own amount), under the order lock. T4 (step 5) uses instead the **contractual cumulative** (ROADMAP decision 2026-12-09; exact formula ADR-002 "T4 re-check"; wording made exact in TASK-027, closing review F02): refunds already executed **by reservations earlier in `reservation_seq` order** (`refunded_minor` minus the refunds of later reservations; a refunded amount that belongs to no request also counts) + amounts of earlier reservations still in flight + the request's own amount. Example: if a later reservation is paid first, its refund does not count in the earlier reservation's prefix. It is not an instantaneous global cap; the absolute refundable balance is still enforced in T4. The published policy version for the tenant is evaluated → `DENIED`, `PENDING_APPROVAL` or `AUTHORIZED`, with a reason code, policy version id and hash. The request and its decision are inserted as one `action_requests` row, together with an `action.requested` audit event, in one transaction (T1). Implemented in TASK-007a as `POST /v1/actions` / `GET /v1/actions/{id}`. Since TASK-008 a new `AUTHORIZED` request is executed before the response (steps 4–6), which reports the resulting state; an idempotent replay never re-dispatches.
   A `require_approval` decision also inserts its approval (`PENDING`, `expires_at = clock_timestamp() + AGENTGUARD_APPROVAL_TTL_SECONDS`, default 900, allowed 60–86400, out of range → the app refuses to start) and an `action.approval_requested` audit event **in the same transaction (T1)**, so a request never exists without its approval or vice versa (TASK-009).
3. **Approve** (T2, gateway, TASK-009): an authenticated reviewer of the same tenant, permitted for the tool, approves or rejects. Self-approval is structurally impossible: agents and reviewers are distinct principal types with distinct credentials, and the approval routes accept reviewer keys only. One transaction: read the approval (no lock, in the reviewer's tenant) → shared policy lock → request `FOR UPDATE` → approval `FOR UPDATE`; then, with `clock_timestamp()` after the locks: (1) reviewer still permitted for the tool in the tenant (else 404, nothing changes); (2) approval `PENDING` and request `PENDING_APPROVAL` (else 409, nothing changes); (3) approval unexpired (else approval and request `EXPIRED`, audit `action.approval_expired`, 409 `APPROVAL_EXPIRED`); (4) approve only: policy still `published` (else both `REVOKED`, audit `action.revoked`, 409 `POLICY_REVOKED`); (5) approve: approval `APPROVED` (`reviewer_id`, `decided_at`), request `AUTHORIZED`, audit `action.approved` (actor = the reviewer); reject: approval and request `REJECTED`, audit `action.rejected`, no effect. Every update is conditional (`… AND status/state = ANY(...)`); zero rows → roll back, re-read and report. After an approve commits, the gateway runs step 4 and 5 before answering.
4. **Issue grant** (T3, gateway, own transaction after T1/T2 committed): shared policy lock → lock the request (still `AUTHORIZED`) → for `require_approval`, lock its approval; with `clock_timestamp()` after the locks: `require_approval` needs an `APPROVED` approval before its deadline (else the request becomes `EXPIRED`, no grant); policy still `published` (else the request becomes `REVOKED`) → insert a single-use grant (`issued_at` = that instant, `expires_at = least(issued_at + 30 s, approval.expires_at)`, fingerprint = the request's `args_fingerprint`) → request `EXECUTING` → audit `action.grant_issued`. Then the gateway sends the executor only the grant id. T3 never changes the approval.
5. **Execute** (T4, one transaction in the executor): read the grant unlocked to find its request, then lock policy (shared) → request → (approval, read only) → grant → order; then read the database clock **once**, `authorized_at = clock_timestamp()` (the linearization point, TASK-016), and judge every deadline against it, strictly (`authorized_at < expires_at`; equal = expired): grant `ISSUED` and unexpired, request `EXECUTING` and authorized by its effect (`allow`; or `require_approval` with an approval that exists, is `APPROVED` — else `FAILED` + `action.integrity_error` — and is unexpired at `authorized_at` — else `EXPIRED`), fingerprint recomputed from the stored row equal to both stored fingerprints, policy still `published`, order in the tenant and its customer still in the agent's scope (TASK-015), same currency, the order's cumulative amount up to this request (in reservation order, `reservation_seq`, re-read under the order row lock) not above the `cumulative_minor` T1 recorded (TASK-017; else `FAILED CUMULATIVE_LIMIT_EXCEEDED`, no effect), the request's own policy version re-evaluated at that contractual cumulative not stricter than the obtained effect (TASK-022; else `FAILED POLICY_STRICTER_AT_EXECUTION`) and enough refundable balance (conditional `UPDATE orders … WHERE refunded_minor + amount <= total_minor`). Success: refund row, grant `CONSUMED` by a conditional update bound to the same instant (`consumed_at = authorized_at … WHERE status = 'ISSUED' AND expires_at > authorized_at`; zero rows → the whole T4 rolls back), request `SUCCEEDED`, audit `action.executed`. Every other outcome commits its state change and audit event (`action.expired`, `action.revoked`, `action.integrity_error`, `action.failed`; grant `EXPIRED`) and no effect. A refused call (used grant, request not `EXECUTING`, or a grant expired on a request that is not `EXECUTING`, e.g. `UNKNOWN`: T4 never expires `UNKNOWN`, the reconciler does) changes nothing but an `action.execution_refused` audit event. The executor never changes approvals: an approval whose deadline passed before T4's check stays `APPROVED` with a past `expires_at`. **Time contract** (ADR-002, PO decision C2 = A): the authorization is valid at `authorized_at`, under all locks, and the effect and the grant consumption are atomic with it; `consumed_at` records that instant, not the commit time. The commit may become visible after a deadline by the commit latency: "no commit after the deadline" is not claimed.
6. **Report / reconcile**: the gateway returns the resulting state (`SUCCEEDED`, `FAILED`, `EXPIRED`, `REVOKED` or `UNKNOWN`). A timeout, connection error or any non-200 answer becomes a conditional `EXECUTING → UNKNOWN` (zero rows → the final state T4 already committed is kept and reported) with audit `action.outcome_unknown`; no retry. Requests that can no longer produce an effect are moved to a final state later by the reconciler (operator-run, see "Reconciler"): `UNKNOWN`/`EXECUTING` whose grant expired (plus the grace) with no refund → `EXPIRED`; `AUTHORIZED` never dispatched → `EXPIRED`; `PENDING_APPROVAL` past its approval deadline → approval and request `EXPIRED`. It never retries, never calls the executor and never writes an effect.

**Path R: read-only tools** (TASK-013). A tool registered with `read_only` (`agentguard.domain.tools.TOOL_SPECS`, `tool_definitions.read_only` since 0010; today only `orders.read`) has no effect to authorize, so it gets no grant and never reaches the executor. A new `allow` request for it is served by the gateway right after T1, in its own transaction R as `gateway_app`:
1. shared policy lock → lock the request (still `AUTHORIZED`, `effect = allow`, no grant; anything else → refused, nothing changes);
2. policy still `published` (else `REVOKED` `POLICY_NOT_PUBLISHED`, nothing read);
3. read the order with `get_order` (tenant and agent subject scopes: the same query as T1's facts; no longer visible → `REVOKED` `ORDER_NOT_VISIBLE`);
4. conditional `AUTHORIZED → SUCCEEDED`, audit `action.read_served` `{request_id, reason_code}` (actor `service` / `gateway`), commit (pause points `read.after_locks`, `read.before_commit`).

The response is the stored request plus `"result": {id, status, currency, total_minor, refunded_minor}` (`status` derived from the balance: `NOT_REFUNDED` / `PARTIALLY_REFUNDED` / `FULLY_REFUNDED`). The result is never persisted, never logged and never in an audit payload. A database error in R → 503, the request stays `AUTHORIZED` and the reconciler expires it (`DISPATCH_ABANDONED`). A replay (same key and arguments; status 200, the replay indicator) returns the stored state only, with `result: null` whatever the stored state: it reads nothing from `orders`, writes no event and changes no state; fresh data needs a new idempotency key, i.e. a new T1 and R (TASK-014, finding H01 of the external audit 2026-12-08: the TASK-013 re-read on replay bypassed the current policy). `GET /v1/actions/{id}` never carries a result. A `require_approval` rule for a read-only tool is a policy validation error since TASK-014 (finding B03), so T1 denies `POLICY_INVALID`; should such a request exist anyway (a pre-TASK-014 database), it is never granted: T3 refuses it (`READ_ONLY_TOOL`, nothing changes) and the reconciler expires it; a grant planted for one makes T4 conclude `FAILED` `INTEGRITY_ERROR`.

See ADR-002 for the exact checks, locks and transactions. Fault injection: `docs/FAULT_MATRIX.md`.

## Reconciler
`python -m agentguard.cli.reconcile run [--tenant <slug>] [--limit N] [--grace-seconds S] [--dry-run]` (TASK-011): one idempotent pass. Owner-run in the `migrate` container (admin URL):
`sudo docker compose run --rm migrate python -m agentguard.cli.reconcile run --tenant acme` (add `--dry-run` first to see what it would do).
- Candidates: one read-only query per kind (stuck execution, abandoned dispatch, overdue approval), tenant-filtered when `--tenant` is given, oldest `(updated_at, id)` first, at most `--limit` (1–1000, default 100) per run.
- Each candidate in its own transaction, as `agentguard_gateway` with `lock_timeout = 5s`, locks in the global order (policy shared → request → approval → grant), decides with `clock_timestamp()` after the locks (`agentguard.domain.reconcile`, cases R1–R6 in ADR-002), applies with conditional updates and writes exactly one audit event (actor `service` / `reconciler`, the request's correlation id). Anomalies (a refund for a request that is not `SUCCEEDED`, a grant in the wrong state) change nothing.
- Grace: `AGENTGUARD_RECONCILE_GRACE_SECONDS` (default 60, 0–3600, out of range → settings fail), `--grace-seconds` overrides it; approval deadlines get no grace.
- Output: one JSON line per candidate `{request_id, tenant, from_state, to_state, result, reason_code}` (`result` `resolved` / `skipped` / `anomaly`; skips say `NOT_DUE`, `NOT_RECONCILABLE`, `RACED` or `LOCKED`), then `{resolved, skipped, anomalies, dry_run}`. Exit 0 no anomalies, 3 anomalies, 2 unknown tenant or invalid arguments/settings (fixed message, no echo), 1 database error.
- Scheduling (cron or a compose loop) is out of scope for v0.1: the operator runs it, or the demo runs it before showing results. Until it runs, a stuck request keeps its state (an expired `PENDING` approval is already unusable and hidden from reviewers).

## Revocation
`python -m agentguard.cli.revoke` (TASK-012), owner-run in the `migrate` container (admin URL), every transaction as `agentguard_policy_admin` with `lock_timeout = 5s`:
- `policy --tenant <slug> --version <uuid>`: exclusive policy lock → version `published → revoked` → every non-final request on it in id order (request → approval → grant locks) → one `policy.revoked` event; one transaction.
- `action --tenant <slug> --request <uuid>`: shared policy lock → request → approval → grant → the rule.
- Both take `--reason-code OPERATOR_REQUEST|SECURITY_INCIDENT|POLICY_ERROR|CUSTOMER_REQUEST`, `--operator <name>` (`^[a-z0-9._-]{1,64}$`, recorded as the audit actor id) and `[--dry-run]` (decides under the same locks, writes nothing).
- Rule: `PENDING_APPROVAL` → approval and request `REVOKED`; `AUTHORIZED` → approval `APPROVED → REVOKED` (if any), request `REVOKED`; `EXECUTING` → grant `ISSUED → EXPIRED`, approval `REVOKED` (if any), request `REVOKED`; `UNKNOWN` (left to the reconciler), final states and inconsistent rows (`anomaly`) → nothing. One `action.revoked` per changed request.
- Output: one JSON line per request `{request_id, from_state, to_state, result}` (`revoked`, `unknown_not_revocable`, `anomaly`; `already_final` for `action`), then a summary (`{policy, requests_revoked, not_revoked, anomalies, dry_run}`, without `policy` for `action`). Exit 0 done, 4 nothing to revoke (policy already revoked or a draft, request final/`UNKNOWN`/anomalous), 2 unknown tenant/version/request or invalid arguments/settings (fixed message, no echo), 1 database error or lock timeout (nothing committed).
- After `revoke policy`, new requests of the tenant get the fail-closed decision (`deny NO_POLICY`) until another version is published.

## State machine
```
RECEIVED → DENIED | PENDING_APPROVAL | AUTHORIZED
PENDING_APPROVAL → AUTHORIZED | REJECTED | EXPIRED | REVOKED
AUTHORIZED → EXECUTING | EXPIRED | REVOKED
AUTHORIZED → SUCCEEDED                          (read-only tool without a grant only: path R, 0010)
EXECUTING → SUCCEEDED | FAILED | EXPIRED | REVOKED | UNKNOWN
UNKNOWN → SUCCEEDED | FAILED | EXPIRED        (EXPIRED: the reconciler, or T4 on an expired grant)
```
`EXECUTING → EXPIRED` (0006): the grant expired before T4 committed. `FAILED` means a confirmed rejection without effect (insufficient refundable balance, currency mismatch, missing order, cumulative limit exceeded at T4 (TASK-017), the request's own policy now stricter for its contractual cumulative (`POLICY_STRICTER_AT_EXECUTION`, TASK-022), integrity error, including a grant for a read-only tool).

### State semantics for clients (TASK-017, audit finding M05)
What a state in an answer means to the caller, and what it should do. The reference client `agentguard.client.intent` implements this table (ADR-002, "Client contract").

| Answer | Meaning | Client action |
|---|---|---|
| `AUTHORIZED`, `EXECUTING` | Decided (allowed or approved); the outcome is pending | Do not create a new request. Read it later (`GET /v1/actions/{id}` or a same-key replay); the reference client reports `OperatorNeeded` |
| `UNKNOWN` | The outcome is not known: the effect may or may not have happened | Never retry with a new key (that could refund twice). An operator reconciles it (`agentguard.cli.reconcile`, then `agentguard.cli.audit trace`) |
| `PENDING_APPROVAL` | Waiting for a reviewer | Wait; read it later |
| `SUCCEEDED`, `FAILED`, `DENIED`, `REJECTED`, `EXPIRED`, `REVOKED` | Final | Nothing to retry under this key; a new intent needs a new key |
| 503 (`DATABASE_UNAVAILABLE`, any 5xx) or a timeout | The call could not be completed **or confirmed**: an earlier transaction of it may have committed | Replay with **the same** Idempotency-Key and body; never a new key. The replay returns the stored request if one exists, or runs T1 if none does |
| 409 `IDEMPOTENCY_CONFLICT` | The key belongs to a different body | Fix the caller; do not reuse the key for another intent |
| other 4xx | The call is not acceptable | Fix the call; nothing was decided **by this call** |
| a 409 or another 4xx (a 401 after the key was revoked, a 403) that follows an attempt of the same intent without a trusted answer, in the same call or an earlier one (post-release review PR-01, TASK-035) | It answers the later attempt only; the earlier one may have committed | Never final, never a new key: keep the intent unresolved and replay the same key and body bytes later (e.g. once a credential for the **same** agent is restored: idempotency is scoped to tenant, agent and key, not to the credential), or hand it to an operator. Within one call the reference client returns `NotConfirmed` with cause `PRIOR_ATTEMPT_UNCERTAIN` (and the answer's code in `answer_code`); across calls the caller tracks it: the demo agent's journal records `NEEDS_RECONCILIATION` (ADR-003 Amendment 6). A `Conflict` or `Rejected` is returned only for a call's first attempt |
| a 200/201 whose body cannot be decoded (its `Content-Encoding`), is not strict JSON (a duplicate key at any depth, `NaN`/`Infinity`/`-Infinity`, not UTF-8; parsed with `parse_strict_json`, canonical form not required), or is not a JSON object with a UUID string `id` and a `state` among the states above (second external review R02, TASK-022; closing review F01, TASK-027) | Unverifiable: something answered, but not this API's contract | Treat it like a 503: replay with the same key and the same body bytes; the reference client ends `NotConfirmed` (`INVALID_RESPONSE`) after N attempts, never `Recorded`. Other fields are not validated. An exception other than httpx's own propagates out of the client; the orchestrator recovers with the same persisted key (Phase 4 criterion P4-A2) |

The reference client's set of acceptable states is taken from the API's own enum (`agentguard.domain.actions.PUBLIC_STATES`: every state a request can be stored in, i.e. all but the internal `RECEIVED`), so a new state cannot be silently read as final. **Phase 4 condition (second external review, condition 2):** the real agent example must persist each intent, its Idempotency-Key and its body **outside the model** (a file or table written before the first call) and resume a `NotConfirmed` or `OperatorNeeded` intent, or one whose `submit` raised, from that record; the model never creates a new intent for one that was not confirmed (closing review, Phase 4 criterion P4-A2). `AUTHORIZED → SUCCEEDED` (0010) is the only conditional transition: the trigger allows it only when the request's tool is `read_only` in `tool_definitions` and no grant exists for it (else 23514 `action_requests_read_only_success`, also for the owner); `verify_chain` allows it only through `action.read_served` on a read-only tool's chain (`TOOL_KIND_MISMATCH` otherwise, also for a grant on a read-only tool). Transitions are conditional updates and are also enforced by a database trigger (`trg_action_requests_guard`, migration 0005, function replaced by 0006 and 0010; the 0010 downgrade restores the 0006 function).

Approvals (`approvals`, 0007): `PENDING → APPROVED | REJECTED | EXPIRED | REVOKED`, `APPROVED → REVOKED`; nothing else, enforced by `trg_approvals_guard`. A `PENDING` approval past its deadline still reads `PENDING` (and its request `PENDING_APPROVAL` on the agent's `GET /v1/actions/{id}`) until something touches it: a reviewer's approve/reject or the reconciler (TASK-011) turns it `EXPIRED`. It is never listed under `PENDING` and can never be approved.

Execution grants (`execution_grants`, 0006): `ISSUED → CONSUMED` (T4 applied the effect) or `ISSUED → EXPIRED` (expired, or T4 concluded without effect); nothing else, enforced by `trg_execution_grants_guard`, which also keeps every column but `status`/`consumed_at` immutable. A grant is `CONSUMED` iff its request is `SUCCEEDED`.

Policy versions (`policy_versions`, 0011, TASK-015): `draft → draft | published`, `published → published | revoked`, `revoked → revoked` only; once published, content and identity (`document`, `sha256`, `tenant_id`, `version`, `id`, `published_at`) are frozen, `revoked_at` is set only by `published → revoked`, and a published or revoked version is never deleted; enforced for every role, the owner included, by `trg_policy_versions_immutable` (23514 `policy_versions_immutable`). See ADR-002, "Scope, policy lifecycle and policy read under the lock".

`RECEIVED` is never stored: the decision is made before the insert, so a row starts directly in the state its decision leads to (`deny` → `DENIED`, `require_approval` → `PENDING_APPROVAL`, `allow` → `AUTHORIZED`), which the same trigger checks on insert.

## Data model (initial)
`tenants`, `agent_principals`, `reviewer_principals`, `api_credentials`, `agent_subject_scopes`, `tool_definitions`, `policy_versions`, `action_requests`, `approvals`, `execution_grants`, `audit_events`, `orders`, `refunds`. Since 0015 (TASK-041), in a schema of their own, `console`: `accounts`, `sessions`, `sign_in_throttle`, `security_events` ("Reviewer accounts" below).

There is no separate `decisions` table: the decision (`effect`, `reason_code`, `rule_id`, `policy_version_id`, `policy_sha256`, `decided_at`) is stored in the `action_requests` row it belongs to, written in the same insert. A request therefore never exists without its decision, and a decision can neither be replaced nor re-evaluated later.

`action_requests` (0005) holds one row per submitted tool call: `id` (generated by the application, because it is part of the fingerprint), tenant and agent (composite FK), `tool_id`/`tool_version` (FK to `tool_definitions`), `resource_id`, `args_canonical` (the exact RFC 8785 text of the normalized arguments), `args_fingerprint`, `request_hash`, `idempotency_key` (`^[A-Za-z0-9_-]{1,128}$`), `correlation_id`, `state`, the decision columns, and `created_at`/`updated_at`. A BEFORE INSERT/UPDATE trigger enforces the initial state, the state machine, and that nothing but `state`/`updated_at` ever changes — also for the table owner, on top of the column privileges. Nobody has `DELETE`.

Canonical JSON is RFC 8785 (JCS), implemented in `agentguard.domain.canonical` for a float-free subset: members sorted by UTF-16 code units, JCS string escaping, raw UTF-8 output, integers as decimal within ±(2**53 − 1). Floats, unsafe integers and unpaired surrogates have no canonical form and are refused. It is used for policy document hashes, `args_canonical`, `request_hash` = SHA-256 of JCS `{tool_id, tool_version, args}` (idempotency comparison) and `args_fingerprint` = SHA-256 of JCS `{tenant_id, principal_id, tool_id, tool_version, resource_id, args, request_id, policy_version_id}` (ADR-002). `args` are the validated arguments in their model's JSON form (for example UUIDs in lower case), so equivalent spellings of one request hash the same.

`api_credentials` (0004) holds one row per issued API key: `key_prefix` (unique, public lookup handle) and `key_hash` = SHA-256 of the full key (`ag_<prefix>_<secret>`, 256-bit random secret). The plaintext key is shown once at issuance and never stored. Exactly one of `agent_id` / `reviewer_id` is set, matching `principal_type`, through composite `(tenant_id, …)` foreign keys. `revoked_at` disables the key. Requests authenticate with `Authorization: Bearer <key>`; the principal and tenant come only from the matching credential row, and every authentication failure returns the same 401 body.

`approvals` (0007): one per `require_approval` request (unique `action_request_id`), composite FKs `(tenant_id, action_request_id)` → `action_requests` and `(tenant_id, reviewer_id)` → `reviewer_principals`, `status`, `created_at`, `expires_at` (> `created_at`; bounds the *effect's* authorization, not only the decision: checked by T2, caps the grant in T3, and must be later than T4's `authorized_at`; not a deadline for T4's commit, see ADR-002 "Time contract"), `reviewer_id` + `decided_at` (set together; set for `APPROVED`/`REJECTED`, unset for `PENDING`/`EXPIRED`, kept for `REVOKED`). No free-text columns. `trg_approvals_guard` (BEFORE INSERT/UPDATE, also binds the owner): inserts start `PENDING` and only for a `require_approval` request; only `status` changes, plus `reviewer_id`/`decided_at` on the single decision `PENDING → APPROVED | REJECTED`. Requests that were `PENDING_APPROVAL` before 0007 were backfilled with an already expired approval (fail closed).

`execution_grants` (0006): `id` (the only thing the executor receives), tenant + request (composite FK to `action_requests`, unique per request), `fingerprint` (lower-case hex), `status` (`ISSUED`/`CONSUMED`/`EXPIRED`), `issued_at`, `expires_at` (> `issued_at`), `consumed_at` (set iff `CONSUMED`; since TASK-016 T4's authorization instant `authorized_at`, so `issued_at <= consumed_at < expires_at`; it is not the commit time). `refunds` has a composite FK `(tenant_id, action_request_id)` → `action_requests` since 0006.

Key constraints: unique `(tenant_id, agent_id, idempotency_key)` on `action_requests`; unique `refunds.action_request_id`; unique `execution_grants.action_request_id`; unique `approvals.action_request_id`; `CHECK (refunded_minor <= total_minor)`; composite foreign keys carry `tenant_id`.

Policy advisory locks (`agentguard.persistence.locks`): `pg_advisory_xact_lock_shared` / `pg_advisory_xact_lock` on `(0x41475056, first 32 bits of the policy version id)`, shared in T1/T2/T3/T4, the reconciler and `revoke action`, exclusive in `revoke policy` (T1: select the published version, lock, re-read its status, select once more if it changed; none published → `deny NO_POLICY`). Lock order everywhere: policy lock → order advisory lock (T1 of `refund.create` only, exclusive, `(0x41474F52, first 32 bits of the order id)`, TASK-017) → `action_requests` row → `approvals` row → `execution_grants` row → `orders` row. The executor has `SELECT` only on `approvals` (row locks would need `UPDATE`), so in T4 it reads the approval without a row lock while it holds the request lock; every writer of an approval (T2, T3, revocation, the reconciler) locks the request first, so the approval cannot change during T4. Service logins set `lock_timeout = 5s`.

## Audit trail
`audit_events` (0002, append-only since 0008) is the record from which an operator reconstructs any action request's history. Every state change of a request made by the service's transactions (T1–T4, R, the reconciler, the revoke CLI) is written in the same transaction as exactly one audit event; the database does not force that event on other statements the roles may run (see [`GUARANTEES.md`](GUARANTEES.md) G4), and the events of one request carry one correlation id (the request's, from T1 on; the reviewer call's own id and the reviewer id go into the T2 payload). Payloads hold ids, reason codes, tool id/version and the decision effect only: never argument values, API keys, key hashes, tokens or passwords.

Catalogue (`agentguard.domain.audit.CATALOGUE`, the single authoritative list; a unit test scans `src/` with `ast` and fails if an emitted `event_type` is not catalogued or a catalogued one is never emitted):

| Event | Actor | Request state after | Emitted by |
|---|---|---|---|
| `action.requested` | agent | `DENIED` / `PENDING_APPROVAL` / `AUTHORIZED` by `effect` | T1 |
| `action.approval_requested` | service (gateway) | unchanged | T1 |
| `action.approved` / `action.rejected` | reviewer | `AUTHORIZED` / `REJECTED` | T2 |
| `action.approval_expired` | service (gateway; reconciler) | `EXPIRED` | T2; reconciler (deadline passed, shape `{request_id, approval_id, reason_code}`) |
| `action.grant_issued` | service (gateway) | `EXECUTING` | T3 |
| `action.executed` | service (executor) | `SUCCEEDED` | T4 |
| `action.read_served` | service (gateway) | `SUCCEEDED` (from `AUTHORIZED` only, read-only tools only) | R (`{request_id, reason_code}`; never result data) |
| `action.expired` | service | `EXPIRED` | T3 (approval no longer valid), T4 (grant or approval expired), reconciler (stuck execution: T4 shape; abandoned dispatch: T3 shape) |
| `action.revoked` | service; operator-cli | `REVOKED` | T2, T3, T4 (policy no longer published); revoke CLI (shape `{request_id, reason_code, revocation}`, `revocation` = `policy` / `action`, actor id = the operator) |
| `policy.revoked` | operator-cli | not a request event (no correlation id) | `revoke policy` (`{policy_version_id, reason_code, requests_revoked}`) |
| `action.failed` / `action.integrity_error` | service (executor) | `FAILED` | T4 |
| `action.outcome_unknown` | service (gateway) | `UNKNOWN` | executor unreachable / unknown answer |
| `action.execution_refused` | service (executor) | unchanged | T4 refusal (grant not usable, request not `EXECUTING`) |
| `api_credential.issued` / `.revoked` | operator-cli | not a request event (no correlation id) | key CLI |
| `console_account.created` / `.disabled` / `.reset` | operator-cli | not a request event (no correlation id, no request id) | account CLI (`{account_id, reviewer_id}`, TASK-041) |

**The `channel` key (TASK-044, ADR-004 Amendment 6, DR-12).** When a reviewer decides in the console, T2's payload of `action.approved`, `action.rejected`, `action.approval_expired` or `action.revoked` has one more key, `"channel": "console"`: the shape is T2's own plus `channel` (`CONSOLE_SHAPE`), allowed only for the actor T2 writes the event as (`CONSOLE_SHAPE_ACTORS`; otherwise `verify_chain` reports `CHANNEL_ACTOR_NOT_ALLOWED`), and `console` is its only value. On an expiry or a revocation it records the channel of the attempt, not an approval. The same decision through `POST /v1/approvals/{id}/…` with a reviewer key writes T2's shape without it, byte for byte as before. The reconciler, T3, T4 and the revoke CLI never write it. The SQL oracle checks it as O9 ([`GUARANTEES.md`](GUARANTEES.md)).

| Event (from T2) | Actor allowed with `channel` | Shape without `channel` (API key) | Shape with `channel` (console) |
|---|---|---|---|
| `action.approved` / `action.rejected` | the reviewer | `{request_id, approval_id, reason_code, reviewer_id, reviewer_correlation_id}` | the same + `channel` |
| `action.approval_expired` (T2's, not the reconciler's) | service `gateway` | the same five keys | the same + `channel` |
| `action.revoked` (T2's, not T3's, T4's or the CLI's) | service `gateway` | the same five keys | the same + `channel` |

Each entry also lists the exact payload key sets its emitting code paths write (for example `action.revoked` has the T2, T3 and T4 shapes) and, since TASK-019, the service actor ids allowed for it (`service_actors`, from `gateway`, `executor`, `reconciler`; for example `action.executed` only `executor`, `action.expired` all three; empty when the event has no service actor). `FORBIDDEN_PAYLOAD_KEYS` = `arguments`, `args`, `args_canonical`, `amount_minor`, `currency`, `order_id`, `key`, `key_hash`, `token`, `password`, at any depth.

`verify_chain(events, current_state, context)` (pure; `context` = the request row's id, agent, tool, version and effect, TASK-019) replays one request's events in id order from `RECEIVED` through the state machine and reports every violation: first event not `action.requested`, an event type that is not a catalogued request event, an illegal transition, a replayed final state different from the stored one, more than one correlation id or request id (the context's included), a missing correlation id, an actor type not allowed for the event, a payload key set not in the catalogue, a forbidden key, an `action.requested` with an unknown effect. Since TASK-019 (audit finding M03) it also checks:
- **cardinality**: exactly one `action.requested`, recording the row's tool, version and effect; at most one `action.approval_requested`, `action.grant_issued` and terminal event; nothing after the terminal event except `action.execution_refused`;
- **presence by path**: a `require_approval` request that left `PENDING_APPROVAL` has its `action.approval_requested` before any reviewer, grant or T4 event; an `allow` request has none; every T4 event follows an `action.grant_issued`;
- **identity links**: one `approval_id`, one `grant_id`, one `request_id`;
- **actor ids**: an agent's is the request's agent, a reviewer's is the payload's `reviewer_id`, a service's is in the event's `service_actors`, an operator's matches the revoke CLI's operator pattern;
- **values**: every payload passes `validate_payload_values`.

Replaying states (not only counting events) is what catches an event in the wrong place, such as an `action.executed` on a `DENIED` request. Violation codes are fixed (`ViolationKind`) and details name event types and keys, never values.

`verify_request_evidence(request, approval, grant, refund, events)` (pure, TASK-019) compares the chain with the stored rows: the events' `approval_id`, `grant_id` and `refund_id` equal the rows' ids; a refund row exists iff the request is `SUCCEEDED` and `refund.create`, and its order, amount and currency equal the request's arguments; for an effectful tool the grant is `CONSUMED` iff the request is `SUCCEEDED` (a read-only tool has no grant); a `SUCCEEDED` `require_approval` request has an `APPROVED` approval. Both prove consistency, not authenticity: a role with `INSERT` can append a false but consistent chain.

Append-only (0008): `trg_audit_events_append_only` (BEFORE UPDATE OR DELETE, per row) and `trg_audit_events_no_truncate` (BEFORE TRUNCATE, per statement) raise SQLSTATE 23514 with the pseudo-constraint `audit_events_append_only`, also for the table owner. The application roles only ever had `INSERT` (and the gateway `SELECT`), so the triggers are defence in depth against them and protection against accidental owner writes; they do not stop a superuser who disables them (see THREAT_MODEL T13). Indexes `(tenant_id, (payload->>'request_id'), id)` and `(tenant_id, correlation_id, id)` serve tracing.

Trace CLI (operator, admin URL, runs in the `migrate` container): `python -m agentguard.cli.audit trace --tenant <slug> (--request <uuid> | --correlation <uuid>)` prints one JSON line per event (`id, occurred_at, event_type, actor_type, actor_id, correlation_id, payload`) and, with `--request`, a final `{"request_id", "current_state", "violations"}` line from `verify_chain` followed by `verify_request_evidence` (the request's arguments are read for the comparison, never printed). `--correlation` only lists the events and prints on stderr that it does not verify them (finding B02). One `REPEATABLE READ, READ ONLY` transaction, every query filtered by the tenant's id. Exit 0 no violations, 3 violations, 2 unknown tenant/request/correlation (one fixed message, no input echoed), 1 database error.

## Database roles
The application roles are `NOLOGIN` group roles created by migration 0003 (grants on `api_credentials` added by 0004, `action_requests` by 0005, `execution_grants`/`refunds` by 0006, `approvals` by 0007). The services connect as login users that inherit from them, created or updated idempotently by `python -m agentguard.cli.db bootstrap-logins` (run as the migration owner): `gateway_app` → `agentguard_gateway`, `executor_app` → `agentguard_executor`, `console_app` → `agentguard_console` (TASK-041), `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION`, passwords from `AGENTGUARD_GATEWAY_DB_PASSWORD` / `AGENTGUARD_EXECUTOR_DB_PASSWORD` / `AGENTGUARD_CONSOLE_DB_PASSWORD` (required; hashed client-side to SCRAM-SHA-256, never printed or logged).

| Role | Can | Cannot |
|---|---|---|
| `migrator` | DDL (migrations only) | Used by any running service |
| `agentguard_gateway` | Read identity/tools/policies/orders/grants/refunds/approvals and `api_credentials` (SELECT only); insert requests (with their decision), approvals, grants, audit; update only state/status columns (`action_requests`: `state`, `updated_at`; `execution_grants`: `status`; `approvals`: `status`, `reviewer_id`, `decided_at`) | Update orders, insert refunds, write `api_credentials`, change request, approval (`expires_at`, request, tenant) or grant content, delete anything, update or delete audit events, update policy status |
| `agentguard_executor` | Read requests, approvals, grants, policies, orders, refunds, agent subject scopes (0011, TASK-015: T4's scope re-check); update grant `status`/`consumed_at`, request state (`state`, `updated_at`), `orders.refunded_minor`; insert refunds and audit | Change policies, approvals, request or grant content; insert or delete requests or grants; read `api_credentials` |
| `agentguard_policy_admin` | Read policies and update `policy_versions.status`/`revoked_at`; read requests and update their `state`/`updated_at`; read approvals and update their `status`; read tenants and grants and update grant `status` (0009, TASK-012); insert audit. Used only by the revoke CLI (`SET LOCAL ROLE`) | Insert refunds, write orders, read or write `api_credentials`, change policy documents, insert grants, change grant content (`consumed_at`, `expires_at`, fingerprint), delete anything |
| `agentguard_auditor` | SELECT `tenants`, `action_requests`, `approvals`, `execution_grants`, `refunds`, `audit_events` (0013, TASK-020). Used only by the trace CLI | Write anything; read credentials, principals, orders, policies |
| `agentguard_key_admin` | SELECT `tenants`, `agent_principals`, `reviewer_principals`; on `api_credentials` INSERT of the six issued columns, SELECT of every column but `key_hash`/`created_at`, UPDATE of `revoked_at` only; INSERT `audit_events` (0013, TASK-020). Used only by the key CLI | Read a key hash back, change a credential's prefix, hash or principal, delete credentials; read or write orders, refunds, requests, grants, approvals, policies, audit history |
| `agentguard_console` | 0015, TASK-041 (ADR-004 §4): schema `console` only. Read `accounts`, the hash included, and update its password columns and `credential_generation`; read and insert `sessions` and update their idle expiry and revocation; read, insert and update `sign_in_throttle`; insert `security_events`. Used by the running console | **Anything in `public`**; create, disable or re-bind an account; delete anything; read or change `security_events` |
| `agentguard_console_admin` | 0015: read `tenants` and `reviewer_principals`, insert `audit_events`; insert `accounts`, read them without the hash, update status, password columns and generation; read `id`, `account_id` and `revoked_at` of `sessions`, revoke and delete them; read, update and delete `sign_in_throttle`. Used only by `accounts create \| disable \| reset` | Read a hash back; read a session's token hash; reviewer permissions; anything on requests, approvals, orders; read audit events |
| `agentguard_console_purge` | 0015 (ADR-004 Amendment 3): read and delete `sessions` and `sign_in_throttle`. Used only by `accounts purge` | Everything else: `accounts`, `security_events`, `audit_events` and the rest of `public` |

`agentguard_gateway` also has, since 0015, `SELECT` on six columns of `console.accounts` and eight of `console.sessions` (never the password hash or the login name), for the session check of TASK-042. The inventories are tested in `tests/integration/test_roles.py` and `test_console_roles.py`.

Grants not yet in place for tables that arrive later (approvals, grants) are added by the migration that creates each table; `action_requests` grants come with 0005. Immutable request content (arguments, fingerprint, policy version) is protected by column-level privileges. Migration 0013 also adds `ck_agent_principals_name_format` / `ck_reviewer_principals_name_format`: principal names match `PRINCIPAL_NAME_PATTERN` (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, `agentguard.auth.principal`).

### Operator CLI → role
Every operator CLI connects with `AGENTGUARD_ADMIN_DATABASE_URL` (the migration owner) and runs `SET LOCAL ROLE <role>` as the first statement of each transaction (`agentguard.persistence.roles`). If the database refuses the role the CLI prints `error: the database refused the operator role; nothing was done` and exits 1 before any other statement. `SET LOCAL ROLE` bounds the transaction, not the credential (the session could `RESET ROLE`); separate operator logins are the production step. With `AGENTGUARD_ENV=prod`, every one of them (and alembic, `bootstrap-logins` and the seed) refuses an owner URL whose password is a development value before building an engine: same list, rule and message as the service secrets, exit 2 (`agentguard.cli.startup.refuse_unsafe_startup`, TASK-021).

| CLI | Role | Why this role |
|---|---|---|
| `agentguard.cli.audit trace` | `agentguard_auditor` | reads the trace, writes nothing |
| `agentguard.cli.keys issue \| revoke` | `agentguard_key_admin` | credentials and their audit events only |
| `agentguard.cli.revoke policy \| action` | `agentguard_policy_admin` | revocation's state changes, no effect |
| `agentguard.cli.reconcile run` | `agentguard_gateway` | the reconciler can do nothing the gateway cannot |
| `agentguard.cli.accounts create \| disable \| reset` (container `console-admin`) | `agentguard_console_admin` | accounts, their sessions and the account events; never reads a hash |
| `agentguard.cli.accounts purge` (container `console-admin`) | `agentguard_console_purge` | deletes old sessions and throttle rows, and can touch nothing else |
| `alembic`, `agentguard.cli.db bootstrap-logins`, `agentguard.seed` | owner (no role switch) | schema, logins and setup: DDL and role management need the owner |

## Guarantees and non-guarantees
The full statement (G1–G8: wording, scope, evidence; deferred hardening with reasons) is [`GUARANTEES.md`](GUARANTEES.md). Every guarantee is a property of the service's authorized transactions (T1–T4, R, the reconciler, revocation) under trusted code, not of every SQL statement the roles allow; out-of-protocol states are detected by the trace and the SQL oracle, not prevented.

- At most one application of the local transactional effect per authorization; exactly one if the executor transaction commits.
- No exactly-once guarantee for external systems. Future external tools need provider idempotency or explicit reconciliation; `UNKNOWN` stays `UNKNOWN` until verified.
- No authorization bypass by the agent within the threat model in `THREAT_MODEL.md`. A compromised gateway, executor, database or host is out of scope.
- The audit trail is append-only against the application roles and accidental owner writes, and verifiable per request for completeness and consistency with the rows (`verify_chain`, `verify_request_evidence`); append-only does not stop a role with `INSERT` from adding false events, the verifier cannot tell a forged consistent chain from a real one, and the trail is not tamper-evident against a database superuser until the v0.2 hash chain.
- SHA-256 (request fingerprint, policy hash) binds data and detects a change between stored copies; it does not authenticate who wrote them.

## v0.2 (in progress)
The design is [ADR-004](adr/ADR-004-reviewer-console.md) (accepted, with Amendments 1 to
6); the plan and gates are in [`ROADMAP.md`](ROADMAP.md), "Phase 5 — v0.2".

### The reviewer console: what exists (TASK-039, TASK-041 to TASK-044)
A third process, `console` (`src/agentguard/console/`, `python -m agentguard.serve console`,
Dockerfile target `console`). A reviewer with an account ("Reviewer accounts" below) can sign
in, choose a password, see the counts of their tenant, the inbox of pending refunds and
everything about one of them, approve or reject one through the gateway, and sign out
("Sign-in and sessions", "The inbox and the decision screen" and "Approve and reject" below).

| Property | Value |
|---|---|
| Address | `http://127.0.0.1:8002`, published on `127.0.0.1` only. `AGENTGUARD_CONSOLE_ORIGIN` must be `http://127.0.0.1:<port>` or `http://localhost:<port>`; anything else, HTTPS included, exits 2 |
| Networks | `console-front` (not internal, console only, to publish the port) and `console-gw` (internal: the console, the gateway and, under the profile `test`, the test runner); `console-db` (TASK-041, internal: `db`, the console and `console-admin`). Never `backend`, `frontend`, `agent-net` or `egress` |
| Credentials | `AGENTGUARD_CONSOLE_TOKEN`, shared with the gateway: 256 random bits (`secrets.token_urlsafe(32)`), sent with every call to `/internal/v1/console/*`. `AGENTGUARD_CONSOLE_DATABASE_URL` (TASK-041): the login `console_app`; any other login refuses to start. No owner URL, no executor token |
| `/readyz` | The gateway's `/readyz` and `SELECT 1` as `console_app`, 2 s each; a fixed 503 if either fails |
| Container | uid 10001, read-only root, tmpfs `/tmp`, no capabilities, `no-new-privileges`, no volume |
| Code | May import `agentguard.domain`, some names of `agentguard.config`, and the logging, correlation and ASGI helpers; never `persistence`, `executor` or `api` (AST guard, and a check of the modules a fresh process loads). One exception (TASK-041): `console/store.py`, and no other file, imports `build_console_engine` and `EngineProbe` from `agentguard.db` |
| Request checks | Exact `Host`; exact `Origin` on every `POST`; then the route matrix (`routes_matrix.py`), which is the run-time allowlist. Forwarded headers are never read |

Every service now runs Uvicorn with proxy-header handling off. The layer that sets the
correlation id, catches unhandled exceptions and writes the access line is `agentguard.asgi`,
shared by the three services; each brings its own fixed 500.

**Residual: the console can open outbound connections (DR-10).** A container on internal
networks only cannot publish a port, so `console-front` is not internal, and nothing
constrains what the console sends out through it. Since TASK-043 the requests of its reviewers
pass through it: customer names, amounts and order ids, which it never stores or logs. It also
holds two secrets, the service token and its database password, and its role can read the
password hashes. The console shares no network with the executor, the agent or the egress
proxy; the reachability test by real address, with positive controls, is TASK-049's.

**Browser tests (TASK-040).** The Compose service `browser` (profile `browser`, Dockerfile
target `browser`) is test-only and never part of a running stack. It joins the console's
network namespace and has no network, port or secret of its own
([`BROWSER_TESTS.md`](BROWSER_TESTS.md)).

### Reviewer accounts (TASK-041)
Migration `0015_console` creates the schema `console` and its four tables (ADR-004 §4 has the
columns). One account belongs to one existing reviewer, for ever: triggers keep its id,
tenant, reviewer and login name, for the owner too, and `credential_generation` never goes
down. `security_events` is append-only. The downgrade drops the schema with everything in it;
the account events already in `audit_events` stay.

`python -m agentguard.cli.accounts` ([`DEMO.md`](DEMO.md), "Reviewer accounts"), one
transaction per command, lock order account → sessions, `lock_timeout` 5 s:

| Command | Effect | Event |
|---|---|---|
| `create` | A new account for an active reviewer that has none: temporary password, 24 h by the database clock, generation 1 | `console_account.created` |
| `disable` | `disabled`, generation + 1, every live session revoked (`ACCOUNT_DISABLED`). Nothing at all if it is already disabled | `console_account.disabled` |
| `reset` | A new temporary password, `active`, generation + 1, every live session revoked (`ACCOUNT_RESET`), the account's throttle row deleted | `console_account.reset` |
| `purge [--dry-run]` | Deletes by the retention below and prints the two counts | none |

Exit 0 done, 2 refused input or unknown target, 1 database error or lock timeout. The events
carry `{account_id, reviewer_id}` and the operator's name as actor. They have no request id or
correlation id, so `verify_chain`, the evidence check, the SQL oracle and `audit trace
--request` never take one for a request's event.

**Retention.** The purge is a command the operator runs; nothing schedules it.

| Rows | Deleted when | Never |
|---|---|---|
| `sessions` | revoked, or expired (the idle expiry is never after the absolute one), more than **7 days** ago | — |
| `sign_in_throttle` | no block in force, `updated_at` older than **24 h** | 100 or more consecutive failures (hard stop): only `reset` clears it |
| `accounts`, `security_events`, `audit_events` | never: the role cannot | |

**Passwords** (`agentguard.console.passwords`): Argon2id, t = 3, m = 64 MiB, p = 4. A new
password is put in Unicode NFC and nothing else (no trimming, no truncation), then must have
15 to 128 characters and at most 512 bytes, and must not be a common one, one repeated
character, or contain the login name. The common ones are
`src/agentguard/console/data/common_passwords.txt`: 365 entries of 15 or more characters,
written for this project and not taken from a breach corpus; there is no outbound lookup.
**This is not a claim of NIST SP 800-63B compliance.** At most 2 hashes run and 8 wait, 5 s at
most, per process; the console runs one process.

### Sign-in and sessions (TASK-042)
ADR-004 §5 to §7 have the rules, and its Amendment 4 how they were read.

**A session** is 256 random bits in the cookie `ag_console`; the database has their SHA-256.
It has a kind (`full`, or `password_change` after a temporary password), the generation of the
account's credential at that moment, and two expiries by the database clock: 30 minutes
without use, and 8 hours in all. One pure rule, `agentguard.domain.sessions.session_refusal`,
says whether it is good. Two services apply it, each to the rows it reads itself:

| | Console | Gateway |
|---|---|---|
| Reads | the session and its account | the same, without the hash and the login name, and the reviewer |
| Admits | `full` on the pages for reviewers; either kind on the password page and sign-out | `full` only, on `/internal/v1/console/*` |
| Judges the reviewer's status | no: its role cannot read it | yes |
| Refuses with | 303 to the sign-in page and `?ended=1`, with the cookie cleared; a temporary session goes to the password page | 401 `SESSION_INVALID`, and the code in the log only |

`GET /internal/v1/console/session` is the gateway's first console route: `{tenant: {slug, name},
reviewer: {name}, tools: […]}`, all from the live session. It needs the service token first, then
exactly one `X-Console-Session`; an API key is refused there, and neither of the two opens
anything on `/v1/*`. The home page shows what it answers, or the fixed 503 if it does not.

**Sign-in** takes the throttle and the account in one read, verifies one password (a dummy one if
there is no usable account) outside any lock, and then opens the session in one transaction:
the account's row is locked, and the generation, the hash, the status, the temporary
password's 24 hours and the waits are judged again. Every failure is the same page, with 403.

| Counter | Key | Waits | Limit |
|---|---|---|---|
| Account | a digest of the login name | after 5 consecutive failures: 1, 2, 4, 8, then 15 minutes | 100 verified failures disable the password until `reset` |
| Unknown login name | one of 4096 buckets (an HMAC under the console token) | the same | stops at 99 |
| Source | a digest of the peer's address, never a header's | after 30 failures: the same; starts again after 15 quiet minutes | stops at 99 |

Behind Docker's NAT every browser of the machine has the same address, so there the source
counter is one for everybody.

**A new password** needs the current one. It raises the generation, ends every session of the
account and opens a new one, in one transaction, with the locks in the order account, session.
A wrong current password counts in the account's counter (TASK-043), with the same waits and
the same hard stop, and never in the source's; during a wait the answer is 429 with the
sign-in's general message. A change that succeeds clears the counter.

**The idle expiry** moves when the person opens a page or sends a form, at most once a minute,
and never for the theme, static files or health. The session's row is locked before the
conditional update, so an ended session is never revived.

`security_events` has one row for each `sign_in.succeeded | .failed | .throttled`,
`session.revoked` (sign-out), `password.changed` and `password.refused` (a wrong current
password, or one sent during a wait): ids and a fixed reason code, never what was typed, a
token or a digest of either.

`AGENTGUARD_CONSOLE_SESSION_IDLE_SECONDS` and `AGENTGUARD_CONSOLE_SESSION_ABSOLUTE_SECONDS`
shorten a session in tests: the browser stack uses 60 and 300 seconds; the integration tests
set the absolute one, and otherwise move a row's dates. `AGENTGUARD_ENV=prod` refuses to start
with anything but the defaults.

### The inbox and the decision screen (TASK-043)
Read-only. ADR-004 §5 and §8 have the contract, and its Amendment 5 how it was read. The gateway
has three more routes for the console, `GET` only, with the credentials of `/session`:

| Route | Answer |
|---|---|
| `/internal/v1/console/overview` | How many wait, what was decided in the last 24 hours by the state of each request now, and how many need an operator |
| `/internal/v1/console/approvals?status=pending&limit=&after=` | The pending approvals by `(expires_at, id)`, at most 50, and a signed cursor. One past its deadline is not in it |
| `/internal/v1/console/approvals/{id}` | One approval with the facts of its request, the two readings of the cumulative amount, the limits to draw, the decision, the events, and `missing` |

- **Scope.** The tenant and the reviewer come from the live session. Every statement that finds
  a request filters by that tenant and by the reviewer's permitted tools: counts, queue and
  detail. Another tenant's id, an unpermitted tool's, an unknown one and a malformed one are the
  same 404. The cursor is signed for one tenant.
- **One snapshot.** Each route is one `REPEATABLE READ, READ ONLY` transaction
  (`persistence/console_reads.py`), without locks, and its `now()` is the `observed_at` of the
  answer. PostgreSQL refuses a write in it.
- **Facts.** The amount, the currency and the order come from the stored canonical arguments. A
  fact that is missing is `null` with a reason code in `missing`, never zero.
- **The cumulative amount** has two readings: what T1 recorded at the request, and T4's prefix
  now (`cumulative_parts` in `persistence/cumulative.py`). The second one is advisory: T4 computes
  its own under its locks.

The console's pages are `/{lang}/` (the counts) and the review screen: the list of pending
requests on the left and one request on the right, or below the list at 880 px and less.
`/{lang}/approvals` opens the first request of the list, `/{lang}/approvals/{id}` that one, and
its row is marked. They work without JavaScript. The pure modules
`console/states.py` (the state matrix), `formatting.py` and `review.py` turn the gateway's
answer into texts, and `catalogue_review.py` has the words in both languages, with a sentence
for every reason code. A page shows only what the gateway answered for that visit: if the
gateway does not answer, the page is the fixed 503.

### Approve and reject (TASK-044)
ADR-004 §5 "Review binding" and §8 have the contract, and its Amendment 6 how it was read. The
console decides nothing: it asks the gateway, which runs the existing T2 and dispatch.

| Step | Where | What |
|---|---|---|
| 1 | console `GET /{lang}/approvals/{id}/approve\|reject` | Reads the approval; only one still waiting and in time gets a form, with a confirmation token (an HMAC under the session token over account, approval, request, fingerprint, verb and time, 10 minutes) |
| 2 | console `POST` same path | `Origin`, `Host`, full session, form token, exact fields, verb, token, freshness; any failure is one 400 page, "Nothing was sent", and nothing is sent |
| 3 | gateway `POST /internal/v1/console/approvals/{id}/approve\|reject` | Body exactly `{request_id, args_fingerprint}`; the approval in the session's scope (404); the stored request id and fingerprint compared (409 `REVIEW_MISMATCH`, nothing written); then T2 with `channel` = `console`, and dispatch, as `POST /v1/approvals/{id}/…` |
| 4 | console | One call, 20 s, never repeated; the result is read back from the gateway: 303 to the decision screen; a 409 shows the stored state with a note; no usable answer is the 502 "We could not confirm the result" |

The reviewer and the tenant come from the live session; the body has no field for them. One
script, `static/js/console.js`, disables the button while a decision is sent and shows the
session notice; every page works without it.

### Planned
- **History, Audit and the Policy Lab** (TASK-045 on). The console decides nothing: approve and
  reject go through the gateway's existing T2 and dispatch, and the gateway derives the reviewer
  from the live session.
- **Sealed audit trail**: an operator-run sealer chains committed audit events outside the
  core transactions, and an offline verifier checks them against signed checkpoints.
- **Policy Lab**: a read-only comparison of a draft policy with the published one, on
  synthetic cases.
- **Verification record** (Amendment 1): the console's Audit page will show the operator's
  record of the last offline verification (`audit_verifications`), not a check of its own.

T1–T4, R, the reconciler, revocation and their lock order do not change.

## Out of scope for v0.1
Policy publication API, simulation and diff (v0.2), web UI, MCP proxy, arbitrary HTTP/SQL/shell tools, real payments, SSO, Kubernetes, queues.
