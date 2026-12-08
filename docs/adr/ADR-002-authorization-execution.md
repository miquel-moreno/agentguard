# ADR-002: Authorization, approval and execution consistency (TOCTOU)

Status: accepted; T1 implemented in TASK-007a, T3/T4, grants, advisory locks and per-service logins in TASK-008; T2 (T-009), reconciliation (T-011) and revocation CLI (T-012) pending · Date: 2026-12-08

## Context
Between deciding, approving and executing an action, state can change: policies are revoked, approvals expire, balances change, responses get lost, processes crash. A single action must never produce an effect with arguments other than those authorised, more than once, or after its authorization stopped being valid.

## Decision

### Separation of duties
- The **gateway** decides and issues a single-use execution grant. It sends the executor only `grant_id`.
- The **executor** never receives arguments. It reads the immutable request from the database, recomputes the fingerprint and re-checks validity and business state before applying the effect.
- Content columns of `action_requests`, `approvals`, `execution_grants` and `policy_versions` are immutable via column-level privileges; only state/status columns are updatable.

### Fingerprint
SHA-256 over an RFC 8785 canonical JSON of `{tenant_id, principal_id, tool_id, tool_version, resource_id, normalized_args, request_id, policy_version_id}`.

### Transactions
| Tx | Owner | Does |
|---|---|---|
| T1 | gateway | Validate, decide, insert request + decision + audit |
| T2 | gateway | Reviewer decision: `UPDATE approvals SET status='APPROVED' WHERE id=? AND status='PENDING' AND expires_at > clock_timestamp()` |
| T3 | gateway | Issue grant: lock request, check `AUTHORIZED`, policy active, approval valid; insert grant (unique per request) with `expires_at = least(clock_timestamp() + 30s, approval.expires_at)`; request → `EXECUTING`. Policy no longer published → request `REVOKED`, no grant |
| T4 | executor | Lock grant; verify `ISSUED` and unexpired (expired → grant and request `EXPIRED`, via `EXECUTING → EXPIRED`); verify fingerprints match; verify approval still `APPROVED` and unexpired; verify policy active; apply conditional balance update; insert refund (unique per request); grant → `CONSUMED`; request → `SUCCEEDED`; audit — **one transaction** |

The commit of T4 is the point of no return. The authorization is consumed atomically with the effect.

### Resolved issues
1. **Clock.** Validity uses `clock_timestamp()` evaluated after all locks of the transaction are held, never `now()` (transaction start) and never the application clock. An authorization is valid iff it is unexpired at that instant.
2. **Reconciler vs in-flight T4.** The reconciler takes the same earlier locks, then locks the grant with `FOR UPDATE SKIP LOCKED`. Locked → T4 in flight → skip. Unlocked, `ISSUED` and expired → set grant and request `EXPIRED` in one transaction; a late T4 then aborts. The reconciler never re-dispatches; retries are new client requests.
3. **Lock order.** Every transaction follows: policy advisory lock → `action_requests` row → `approvals` row → `execution_grants` row → `orders` rows by ascending id. Revocation follows the same order. Each role sets `lock_timeout`.
4. **Policy locking without extra privileges.** Row-locking `policy_versions` with `FOR SHARE` would require granting UPDATE on that table (to be confirmed for the pinned PostgreSQL version). Instead, use transaction-level advisory locks keyed by `policy_version_id`: shared in T2/T3/T4, exclusive in revocation. Only `policy_admin` may update policy status, and its only code path takes the exclusive lock. Advisory locks are cooperative; this is documented.
5. **No overwrite of final states.** Every change is `UPDATE … WHERE id=? AND state = ANY(allowed_from)`; zero rows → re-read and return the actual state. A trigger rejects transitions outside the state machine. `UNKNOWN` is only reachable from `EXECUTING`, so a late timeout never overwrites `SUCCEEDED`.
6. **Approval expiry.** `approvals.expires_at` is the deadline for execution to commit, not only for the decision. T4 re-checks it in addition to the grant expiry. After `APPROVED` the only allowed transition is `REVOKED`.
7. **Revocation in v0.1.** CLI only: `agentguard admin revoke-policy --tenant <t> --version <v> --reason <text>` and `agentguard admin revoke-action --id <id> --reason <text>`, using `policy_admin`. Takes the exclusive advisory lock, moves pending/authorized/unconsumed requests to `REVOKED`, writes an audit event with `actor=operator-cli`.

### Concurrency outcome for a revocation racing T4
Exactly one of: revocation commits first → T4 sees revoked policy → `REVOKED`, no effect; or T4 commits first → `SUCCEEDED`, one effect, recorded under the policy valid at that instant.

### Implementation notes (TASK-008)
- **Advisory locks implemented** in `agentguard.persistence.locks`: `lock_policy_shared` / `lock_policy_exclusive` use `pg_advisory_xact_lock_shared` / `pg_advisory_xact_lock` with the two-int key `(0x41475056, first 32 bits of the policy version UUID)`. Transaction-scoped, so a pooled connection never keeps one. Key collisions between versions only over-serialise. T3 and T4 take the shared lock; the integration tests take the exclusive one to revoke.
- **T4 lock sequence**: read the grant without a lock (only to learn its tenant and request) → read the request's immutable `policy_version_id` → shared policy lock → `FOR UPDATE` request → grant → order; then re-read the grant's status and `expires_at > clock_timestamp()` in a separate statement, so expiry is judged after every lock is held.
- **Executor fails closed** for any request whose effect is not `allow` until approvals exist (T-009), and for tools without an executor handler (`orders.read` → `FAILED UNSUPPORTED_TOOL`).
- **Grant status after a non-effect outcome**: `EXPIRED` (expired, revoked, failed, integrity error). `CONSUMED` only together with the effect, so `CONSUMED` ⇔ `SUCCEEDED`.
- **Refusal vs. conclusion**: a grant that is not `ISSUED` (used, expired, unknown) or a request not in `EXECUTING` (e.g. already `UNKNOWN` after a gateway timeout) is refused without any state change (audit `action.execution_refused`), so a late call can never turn `UNKNOWN` into a guess; reconciliation decides it (T-011).
- `lock_timeout = 5s` is set on the `gateway_app` and `executor_app` logins by `bootstrap-logins`.
- Not yet implemented here: approval checks in T3/T4 (T-009), reconciler (T-011), revocation CLI (T-012), test pause points (`AGENTGUARD_TEST_HOOKS`).

## Required deterministic tests
- T4 blocked by a test-held lock past `expires_at` → aborts `EXPIRED`, 0 effects.
- Reconciler with T4 holding the grant lock → skips; T4 commits; reconciler adopts `SUCCEEDED`.
- Reconciler expires first → late T4 aborts, 0 effects.
- 200-iteration stress mixing T4, approval, revocation and reconciler → no SQLSTATE `40P01`; invariants hold.
- Revocation vs T4 behind a barrier → exactly one of the two outcomes above.
- Executor commits, response dropped, gateway timeout handler runs → state remains `SUCCEEDED`.
- Direct illegal transition (`SUCCEEDED → UNKNOWN`) → rejected by trigger.
- Approval expires before T4 → abort `EXPIRED`, 0 effects.
- Revoke CLI → pending and authorized requests `REVOKED`; later approval or T4 rejected; audit event present.
- `executor_app` attempting `UPDATE policy_versions` → permission denied.

Synchronisation uses test-held locks and injectable pause points, not sleeps (except where a real time interval is the subject). Pause points exist only with `AGENTGUARD_TEST_HOOKS=1`, which the app refuses unless `AGENTGUARD_ENV=test`.

## Consequences
- More database-level design than a typical CRUD service; this is the core value of the project and is what the tests demonstrate.
- Guarantee is local and transactional only; no exactly-once claim for external systems.
