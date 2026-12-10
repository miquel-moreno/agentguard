# ADR-002: Authorization, approval and execution consistency (TOCTOU)

Status: accepted; T1 implemented in TASK-007a, T3/T4, grants, advisory locks and per-service logins in TASK-008, T2 and approval-aware T3/T4 in TASK-009; reconciliation and the expiry sweeper in TASK-011; revocation CLI, T1 policy lock and pause points in TASK-012; scope revalidation in T4, the policy version lifecycle trigger and T1's policy read under the lock in TASK-015; the time contract (single database-clock linearization point in T4, conditional grant consumption) and "T4 never expires `UNKNOWN`" in TASK-016; the complete audit verifier and the row evidence check, with the equivalences restated as properties of the authorized transactions, in TASK-019 · Date: 2026-12-09

## Context
Between deciding, approving and executing an action, state can change: policies are revoked, approvals expire, balances change, responses get lost, processes crash. A single action must never produce an effect with arguments other than those authorised, more than once, or under an authorization that was not valid at its linearization point (see "Time contract").

## Decision

### Separation of duties
- The **gateway** decides and issues a single-use execution grant. It sends the executor only `grant_id`.
- The **executor** never receives arguments. It reads the immutable request from the database, recomputes the fingerprint and re-checks validity and business state before applying the effect.
- Content columns of `action_requests`, `approvals`, `execution_grants` and `policy_versions` are immutable via column-level privileges; only state/status columns are updatable. Guard triggers also bind the table owner: 0005/0006/0007 for requests, grants and approvals, and since 0011 (TASK-015) the lifecycle trigger for `policy_versions` (see "Policy version lifecycle").

### Fingerprint
SHA-256 over an RFC 8785 canonical JSON of `{tenant_id, principal_id, tool_id, tool_version, resource_id, normalized_args, request_id, policy_version_id}`.

### Transactions
| Tx | Owner | Does |
|---|---|---|
| T1 | gateway | Validate, decide, insert request + decision + audit; for `require_approval` also the `PENDING` approval (`expires_at = clock_timestamp() + TTL`) + audit, in the same transaction |
| T2 | gateway | Reviewer decision under policy (shared) → request → approval locks: reviewer permitted, approval `PENDING` + request `PENDING_APPROVAL`, approval unexpired (else both `EXPIRED`), policy published (approve only; else both `REVOKED`); then `APPROVED` + `AUTHORIZED` or `REJECTED` + `REJECTED`, conditional updates |
| T3 | gateway | Issue grant: lock request, check `AUTHORIZED`, policy active, approval valid; insert grant (unique per request) with `expires_at = least(clock_timestamp() + 30s, approval.expires_at)`; request → `EXECUTING`. Policy no longer published → request `REVOKED`, no grant |
| T4 | executor | Take every lock; read the database clock once (`authorized_at`, the linearization point, TASK-016); verify grant `ISSUED` and `authorized_at < grant.expires_at` (expired → grant and request `EXPIRED`, via `EXECUTING → EXPIRED`, only for an `EXECUTING` request; any other request is refused unchanged); verify request `EXECUTING`; verify approval still `APPROVED` and `authorized_at < approval.expires_at`; verify fingerprints match; verify policy active; verify the order is in the tenant and its customer still in the agent's scope (TASK-015; else `REVOKED RESOURCE_OUT_OF_SCOPE`); for `refund.create`, the cumulative amount before this request plus its amount is at most the one T1 recorded (TASK-017; else `FAILED CUMULATIVE_LIMIT_EXCEEDED`); apply conditional balance update; insert refund (unique per request); grant → `CONSUMED` with `consumed_at = authorized_at`, conditional on `status = 'ISSUED' AND expires_at > authorized_at`; request → `SUCCEEDED`; audit — **one transaction** |

The authorization is judged once, at T4's linearization point, and consumed atomically with the effect: the effect, the grant consumption, the state change and the audit event commit together or not at all. The commit makes them visible; it is not the instant at which validity is judged and may follow a deadline by the commit latency (see "Time contract").

### Resolved issues
1. **Clock.** Validity uses `clock_timestamp()` evaluated after all locks of the transaction are held, never `now()` (transaction start) and never the application clock. In T4 it is read exactly once (`authorized_at`) and every deadline is compared with that one value, strictly (`authorized_at < expires_at`; equal = expired). An authorization is valid iff it is unexpired at that instant; nothing is claimed about the commit instant (see "Time contract").
2. **Reconciler vs in-flight T4.** The reconciler takes the same locks in the same order (policy shared → request → approval → grant). T4 also locks the request row before the grant, so the two serialise on the request row; `SKIP LOCKED` on the grant (the original plan) would add nothing and is not used. A reconciler that cannot get a lock within `lock_timeout` (5 s) skips the candidate (`LOCKED`). Unlocked, `ISSUED`, expired past the grace and no refund → grant and request `EXPIRED` in one transaction; a late T4 is then refused (grant not `ISSUED`). T4 first → the reconciler sees the new state under the lock and skips (`RACED`). The reconciler never re-dispatches; retries are new client requests. See "Reconciliation (TASK-011)".
3. **Lock order.** Every transaction follows: policy advisory lock → order advisory lock (T1 of `refund.create` only, TASK-017) → `action_requests` row → `approvals` row → `execution_grants` row → `orders` rows by ascending id. Revocation follows the same order. Each role sets `lock_timeout`.
4. **Policy locking without extra privileges.** Row-locking `policy_versions` with `FOR SHARE` would require granting UPDATE on that table (to be confirmed for the pinned PostgreSQL version). Instead, use transaction-level advisory locks keyed by `policy_version_id`: shared in T2/T3/T4, exclusive in revocation. Only `policy_admin` may update policy status, and its only code path takes the exclusive lock. Advisory locks are cooperative; this is documented.
5. **No overwrite of final states.** Every change is `UPDATE … WHERE id=? AND state = ANY(allowed_from)`; zero rows → re-read and return the actual state. A trigger rejects transitions outside the state machine. `UNKNOWN` is only reachable from `EXECUTING`, so a late timeout never overwrites `SUCCEEDED`.
6. **Approval expiry.** `approvals.expires_at` bounds the effect's authorization, not only the reviewer's decision: T2 checks it, T3 caps the grant at it, and T4 requires `authorized_at < approval.expires_at` at its linearization point, in addition to the grant expiry. It is **not** a deadline for the commit: a T4 authorized before it may commit after it (see "Time contract"). After `APPROVED` the only allowed transition is `REVOKED`.
7. **Revocation in v0.1.** CLI only (implemented in TASK-012, see "Revocation (TASK-012)"): `python -m agentguard.cli.revoke policy --tenant <t> --version <uuid>` and `… action --tenant <t> --request <uuid>`, each with `--reason-code` (a fixed code, never free text), `--operator` and `[--dry-run]`, running as `agentguard_policy_admin`. `revoke policy` takes the exclusive advisory lock, revokes the version and moves every revocable request on it to `REVOKED` in one transaction; `revoke action` takes the shared lock and revokes one request. Every change is audited with actor `operator-cli`.

### Concurrency outcome for a revocation racing T4
Exactly one of: revocation commits first → T4 sees revoked policy → `REVOKED`, no effect; or T4 commits first → `SUCCEEDED`, one effect, authorized under the policy that was published at T4's linearization point. Unlike a deadline, a revocation cannot slip in between T4's check and its commit: T4 holds the shared policy lock until it commits, and the revocation's exclusive lock waits for it.

### Time contract (TASK-016, PO decision C2 = A)
External audit 2026-12-08, finding **H02** (`docs/audits/2026-12-08_phase3_audit_result.md` §4, gate C2). This ADR used to claim both that validity is judged at the instant after the locks and that `approval.expires_at` is the deadline for the effect to **commit**. Those are different promises. T4 used to read its deadlines as booleans (`expires_at > clock_timestamp()` in SQL), then write, then commit, so a pause or latency after the check could cross the deadline, and no test covered that window. The Product Owner chose option A (`docs/ROADMAP.md`); this section is the contract.

**Linearization point.** Inside T4, once every lock is held (after the `t4.after_locks` pause point), T4 reads the database clock **once**: `authorized_at = clock_timestamp()` (`executor.service._AUTHORIZED_AT`). Every time check of T4 uses that one value, and nothing reads the clock again for a decision:
- the grant is valid iff `authorized_at < grant.expires_at`;
- for a `require_approval` request, the approval is valid iff `authorized_at < approval.expires_at`.

**Strict comparisons.** Equality means expired. The deadlines are read as timestamps and compared in the pure decision (`domain.execution.grant_valid_at`, `approval_valid_at`, `decide_execution(…, *, authorized_at)`: keyword-only, no default), never as booleans computed elsewhere. The same `<` is used by the reconciler's R3/R6 (`expires_at <= now` is expired) and by T2/T3.

**The effect is bound to that instant.** The checks and the writes follow each other with no pause point, sleep or other I/O between them. The grant is consumed by a conditional update that persists the instant:

```sql
UPDATE execution_grants SET status = 'CONSUMED', consumed_at = :authorized_at
WHERE id = :grant_id AND status = 'ISSUED' AND expires_at > :authorized_at
```

Zero rows → `InvariantViolationError`: the whole T4 rolls back (balance update and refund row included) and fails closed (executor 5xx, gateway `UNKNOWN`, reconciled later). This cannot happen on the code paths, because the status is read under the grant's row lock and `expires_at` is immutable. It is defence in depth: the update itself enforces the contract. 0006's `consumed_at >= issued_at` holds, because `authorized_at` is read in a T4 that starts after T3 committed `issued_at`.

**`consumed_at` is the authorization instant, not the commit time.** It is the instant at which the authorization was judged valid; the row becomes visible at commit, later.

**What is claimed:**
- the authorization was valid at `authorized_at`, measured by the database clock while every lock of T4 is held;
- the effect, the grant consumption (recording `authorized_at`), the state change and the audit event are atomic with it.

**What is not claimed:**
- "no commit after the deadline". The commit can become visible after a grant or approval deadline, by the commit latency or by a pause between the check and the commit (tested at `t4.before_commit`). No second clock read and no deferred trigger could close that window (the commit itself takes time), so none is offered.
- An observer that reads `clock_timestamp()` after T4's commit may see a time later than `expires_at` while `consumed_at < expires_at`. That is the contract working as defined, not a violation.

**`UNKNOWN` is never expired by T4 (finding B04).** Before TASK-016, the grant-expiry check came before the request-state check, so a late T4 on an `UNKNOWN` request with an expired grant concluded it `EXPIRED` (`UNKNOWN → EXPIRED` is allowed for reconciliation). That skipped the reconciler and its grace period and contradicted the refusal rule below. Now, when the grant is expired at `authorized_at`, only an `EXECUTING` request is concluded `EXPIRED` (as before). Any other request, `UNKNOWN` in particular, is refused with nothing changed except the existing `action.execution_refused` event (reason `GRANT_NOT_USABLE`: an expired grant cannot be used). The reconciler, after its grace, stays the only writer of `UNKNOWN → EXPIRED` (R3). With an unexpired grant, an `UNKNOWN` request is refused with `REQUEST_NOT_EXECUTING`. That is the existing behaviour, kept: T4 never applies an effect for an `UNKNOWN` request.

**Tests.** Unit: `tests/unit/test_time_contract.py` (U1 boundaries, equality and ±1 µs, for grant and approval; U2 one clock value, structurally; U3 the consumption statement; U4 B04). Integration, owner-run: `tests/integration/test_time_contract.py`, with the real executor path, deadlines of a few seconds set from the database clock, waits on a separate connection with `pg_sleep` that takes no lock T4 holds, and `assert_global_invariants` plus a verifying chain at the end of each test:
- I1/I2: a grant or approval deadline crossed while T4 is paused at `t4.after_locks` → `EXPIRED`, no refund;
- I3/I4: crossed while T4 is paused at `t4.before_commit` → `SUCCEEDED`, one refund, `consumed_at < expires_at`, and a clock read after the release is greater than `expires_at`;
- I5: a late T4 on `UNKNOWN` past the grant expiry changes nothing; the reconciler resolves it after its grace;
- I6: `issued_at <= consumed_at < expires_at`, and `consumed_at` is later than a clock reading taken while T4 was paused at `t4.after_locks`.

### Implementation notes (TASK-008)
- **Advisory locks implemented** in `agentguard.persistence.locks`: `lock_policy_shared` / `lock_policy_exclusive` use `pg_advisory_xact_lock_shared` / `pg_advisory_xact_lock` with the two-int key `(0x41475056, first 32 bits of the policy version UUID)`. Transaction-scoped, so a pooled connection never keeps one. Key collisions between versions only over-serialise. T3 and T4 take the shared lock; the integration tests take the exclusive one to revoke.
- **T4 lock sequence**: read the grant without a lock (only to learn its tenant and request) → read the request's immutable `policy_version_id` → shared policy lock → `FOR UPDATE` request → (approval, read only, TASK-009) → grant → order; then (since TASK-016) read `clock_timestamp()` once as `authorized_at` and re-read the grant's status and `expires_at` in separate statements, so expiry is judged after every lock is held, against that one instant (see "Time contract").
- **Executor fails closed** for any request whose effect is not `allow` (since TASK-009: except `require_approval` with a valid approval), and for tools without an executor handler (`FAILED UNSUPPORTED_TOOL`). Since TASK-013 a grant for a read-only tool (`orders.read`) is `FAILED INTEGRITY_ERROR`: read-only tools never get a grant (see "Read-only tools").
- **Grant status after a non-effect outcome**: `EXPIRED` (expired, revoked, failed, integrity error). `CONSUMED` only together with the effect, so on the service's paths `CONSUMED` ⇔ `SUCCEEDED` (checked per request by `verify_request_evidence` and by the SQL oracle O3, TASK-019).
- **Refusal vs. conclusion**: a grant that is not `ISSUED` (used, expired, unknown) or a request not in `EXECUTING` (e.g. already `UNKNOWN` after a gateway timeout) is refused without any state change (audit `action.execution_refused`), so a late call can never turn `UNKNOWN` into a guess; reconciliation decides it (T-011). Since TASK-016 this holds whether or not the grant has expired: an `ISSUED` grant expired at `authorized_at` on a non-`EXECUTING` request is refused (`GRANT_NOT_USABLE`), unexpired it is refused as before (`REQUEST_NOT_EXECUTING`). Before TASK-016 the expired case concluded `UNKNOWN → EXPIRED` (audit finding B04, see "Time contract").
- `lock_timeout = 5s` is set on the `gateway_app` and `executor_app` logins by `bootstrap-logins`.
- Not yet implemented here: reconciler (T-011), revocation CLI (T-012), test pause points (`AGENTGUARD_TEST_HOOKS`).

### Implementation notes (TASK-009)
- **T2 implemented** in `agentguard.persistence.approvals` (decision logic in `agentguard.domain.approvals.decide_review`): read the approval without a lock inside the reviewer's tenant → shared policy lock → request `FOR UPDATE` → approval `FOR UPDATE` → status, `expires_at > clock_timestamp()`, policy status and the reviewer's tool permission read in separate statements after the locks. Order of checks: permission (404, nothing changes) → `PENDING`/`PENDING_APPROVAL` (409, nothing changes) → deadline (commit `EXPIRED`/`EXPIRED`, 409) → approve only: policy published (commit `REVOKED`/`REVOKED`, 409) → `APPROVED`/`AUTHORIZED` or `REJECTED`/`REJECTED`. Updates are `… AND status/state = ANY(...)` with the status observed under the lock; zero rows → rollback, re-read, report (never overwrite).
- **T2 uses the same lock order as T3/T4.** A reviewer decision therefore serialises with grant issuance and execution on the request row, cannot deadlock with them, and is serialised against revocation by the shared policy lock. Ten concurrent approvals of one approval yield one `APPROVED`, one grant, one effect.
- **T3 implemented approval-aware** (`agentguard.domain.approvals.decide_grant`): for `require_approval` the approval is locked after the request; it must be `APPROVED` and unexpired at the clock reading taken after the locks (else request `EXPIRED`, no grant). The grant gets `issued_at` = that reading and `expires_at = least(issued_at + 30 s, approval.expires_at)` (computed in `grant_expires_at`), so a grant never outlives its approval.
- **T4 implemented approval-aware** (`agentguard.domain.execution.decide_execution`): after the grant and request-state checks, `allow` passes; `require_approval` needs its approval to exist and be `APPROVED` (else `FAILED APPROVAL_INTEGRITY_ERROR`, audit `action.integrity_error`) and `authorized_at < expires_at`, at T4's single clock reading after all locks (TASK-016; else request and grant `EXPIRED`, reason `APPROVAL_EXPIRED`, audit `action.expired`); any other effect fails closed (`APPROVAL_REQUIRED`). The approval checks come before the fingerprint, policy and business checks.
- **The executor never changes approvals** (it has `SELECT` only). An approval whose deadline passed between T3 and T4 therefore stays `APPROVED` with a past `expires_at`; the request and grant are `EXPIRED` and no effect happened. Because the executor cannot row-lock approvals (`FOR UPDATE`/`FOR SHARE` require `UPDATE`), T4 reads the approval while holding the request lock; every writer of an approval locks the request first (T2, T3; revocation and the sweeper must too), which keeps the read stable. This is cooperative, like the policy advisory locks.
- **Self-approval** is structurally impossible: agents and reviewers are distinct principal types (`api_credentials.principal_type`, separate tables), and the approval routes accept reviewer keys only. Tenant and tool permission are re-checked inside T2.
- **Audit correlation**: `action.approval_requested`, `action.approved`, `action.rejected`, `action.approval_expired` (and `action.revoked` from T2) carry the action request's `correlation_id`; the reviewer id and the reviewer call's own correlation id are in the payload.
- **Pending past the deadline**: until something touches it, an expired `PENDING` approval stays `PENDING` and its request `PENDING_APPROVAL` (visible on the agent's `GET`); it is hidden from the reviewer list and can never be approved. Since TASK-011 the reconciler expires both (case R6 below).

### Reconciliation (TASK-011)
An operator-run, idempotent, single-pass job (`python -m agentguard.cli.reconcile run`, decision in `agentguard.domain.reconcile`, database side in `agentguard.persistence.reconcile`). It moves requests that can no longer produce an effect to a final state, with exactly one audit event per change. It **never creates, retries or guesses an effect**: it never calls the executor and never writes `refunds`, `orders`, `policy_versions` or `api_credentials`.

**Why this is safe.**
- The local effect is transactional. On the service's paths a refund row exists for a request ⇔ T4 committed `SUCCEEDED`, in the same transaction that consumed the grant (a property of the authorized transactions, not a database constraint: a refund written outside T4 is what the reconciler reports as an anomaly, see `docs/GUARANTEES.md` G1).
- T4 applies an effect only for an `EXECUTING` request whose grant is `ISSUED` and unexpired at its single `clock_timestamp()` reading taken under the locks (`authorized_at`), and it never changes a request that is not `EXECUTING`: since TASK-016 not even to expire it (B04). An expired grant on an `EXECUTING` request ends `EXPIRED` without effect.
- Therefore, under the request row lock:
  - a request in `UNKNOWN`, or in `EXECUTING` with an expired grant, and with no refund row, has had no effect and can never get one;
  - a request in `AUTHORIZED` with no grant has not been dispatched. Re-dispatching it late would surprise the caller (who was told the outcome was not known, or never got an answer), so it fails closed: `EXPIRED`.

**Cases** (judged on a snapshot read after the locks; first match wins):

| Case | Condition under lock | Result |
|---|---|---|
| R1 | request `UNKNOWN`, refund exists | anomaly `REFUND_WITHOUT_SUCCESS`, nothing changes |
| R2 | request `EXECUTING`, refund exists | anomaly `REFUND_WITHOUT_SUCCESS`, nothing changes |
| R3 | request `UNKNOWN` or `EXECUTING`, grant `ISSUED`, `grant.expires_at + grace <= now`, no refund | grant `EXPIRED`, request `EXPIRED`, reason `RECONCILED_NO_EFFECT`, audit `action.expired` `{request_id, grant_id, reason_code}` |
| R4 | request `UNKNOWN` or `EXECUTING`, grant missing or not `ISSUED`, no refund | anomaly `GRANT_STATE_MISMATCH`, nothing changes |
| R5 | request `AUTHORIZED`, no grant, `updated_at + grace <= now` | request `EXPIRED`, reason `DISPATCH_ABANDONED`, audit `action.expired` `{request_id, reason_code}` |
| R6 | request `PENDING_APPROVAL`, approval `PENDING`, `approval.expires_at <= now` (no grace: the deadline is the rule) | approval `EXPIRED`, request `EXPIRED`, reason `APPROVAL_DEADLINE_PASSED`, audit `action.approval_expired` `{request_id, approval_id, reason_code}` |
| — | anything else (already final, deadline not reached, grace not elapsed) | skip |

`grace` = `AGENTGUARD_RECONCILE_GRACE_SECONDS` (default 60, 0–3600, out of range → `Settings()` raises), overridable with `--grace-seconds` within the same bounds. Anomalies write no audit event (they change no state) and make the CLI exit 3: they mean tampering or a bug and need a human. An approval that is `APPROVED` while its request is `AUTHORIZED` without a grant (R5) stays `APPROVED`: the only transition out of `APPROVED` is `REVOKED`.

**Transactions.** Candidates come from one read-only query per kind (stuck execution R1–R4, abandoned dispatch R5, overdue approval R6) with only the coarse conditions in SQL, filtered by tenant when given, ordered by `(updated_at, id)` and cut to `--limit` (1–1000, default 100) over all kinds. Each candidate then gets its own transaction:
1. `SET LOCAL ROLE agentguard_gateway` and `SET LOCAL lock_timeout = '5s'`;
2. read the request's `policy_version_id` unlocked;
3. lock in the global order: shared policy advisory lock → request `FOR UPDATE` → approval `FOR UPDATE` (if any) → grant `FOR UPDATE` (if any);
4. read `clock_timestamp()` and whether a refund exists; the locked rows' statuses are the ones read by the locking statements;
5. a request whose state changed since it was selected → skip `RACED`; else decide;
6. apply with conditional updates (`… AND status = ANY(...)`, `… AND state = ANY(...)` from what was seen under the locks); zero rows → roll back, skip `RACED`;
7. one audit event (actor `service` / `reconciler`, the request's `correlation_id`); commit.
A lock timeout, deadlock or serialization failure rolls the candidate back and reports `LOCKED`; the run goes on. `--dry-run` decides under the same locks and rolls back, so nothing is written.

**Gateway role.** The reconciler runs in the `migrate` container with the migration owner's URL (like the other operator CLIs) but drops to `agentguard_gateway` in every transaction. The gateway role can change request state, grant status and approval status, and can read refunds, but cannot write `refunds` or `orders` (42501), so even a bug in the reconciler cannot create an effect; it cannot do anything the running gateway could not already do. Writers of approvals lock the request first (ADR item 3 and TASK-009 notes); the reconciler does too.

**No retries.** The reconciler never re-dispatches an `AUTHORIZED` request and never calls the executor for an `UNKNOWN` one. A caller who still wants the effect submits a new request (new idempotency key) and goes through the policy again.

**`UNKNOWN` semantics.** `UNKNOWN` means the gateway does not know whether T4 committed. For the local, transactional refund the database is the provider: the refund row and the grant status say exactly what happened, and an expired, unconsumed grant proves no effect can ever happen, so expiry resolves it. **For a future external tool this is not true**: the effect may have happened at the provider even though nothing was recorded locally, so `UNKNOWN` must be resolved by querying the provider (by its idempotency key) and never by expiry alone. Such a tool needs its own reconciliation case before it ships; the cases above must not be applied to it.

Scheduling (cron or a compose loop) is out of scope for v0.1: the operator runs the CLI, or the demo runs it before showing results.

### Revocation (TASK-012)
`agentguard.persistence.revocation`, with the pure rule in `agentguard.domain.revocation`. Every transaction starts with `SET LOCAL ROLE agentguard_policy_admin` and `SET LOCAL lock_timeout = '5s'`.

**Per-request rule** (decided under the locks; one `action.revoked` event per changed request, actor `operator-cli`, actor id = `--operator`, the request's `correlation_id`, payload `{request_id, reason_code, revocation}` with `revocation` = `policy` | `action`):

| Request state | Approval | Grant | Change |
|---|---|---|---|
| `PENDING_APPROVAL` | `PENDING` | none | approval → `REVOKED`, request → `REVOKED` |
| `AUTHORIZED` | none or `APPROVED` | none | approval `APPROVED` → `REVOKED` (if any), request → `REVOKED` |
| `EXECUTING` | none or `APPROVED` | `ISSUED` | grant → `EXPIRED`, approval → `REVOKED` (if any), request → `REVOKED` |
| `UNKNOWN` | any | any | nothing (`unknown_not_revocable`) |
| final | any | any | nothing (`already_final`) |
| anything else (e.g. `EXECUTING` without an `ISSUED` grant, `RECEIVED`) | | | nothing (`anomaly`) |

**`revoke policy`**, one transaction: resolve the tenant and version (unknown → exit 2) → exclusive advisory lock → re-read the status (`revoked` → `already_revoked`, `draft` → `not_published`; exit 4, nothing written) → version `published` → `revoked` (`revoked_at = clock_timestamp()`) → every non-final request on the version in id order (lock request → approval → grant, apply the rule) → one `policy.revoked` event (actor `operator-cli`, no correlation id, payload `{policy_version_id, reason_code, requests_revoked}`) → commit. A version with no open request is still revoked (exit 0).

**`revoke action`**: resolve → shared lock on the request's version (if any) → request → approval → grant → rule → commit. Exit 4 when nothing changes (`UNKNOWN`, final, anomaly).

**Exit codes**: 0 done; 4 nothing to revoke; 2 unknown target or invalid input (fixed message, the input is never echoed); 1 database error, including a lock timeout (nothing committed). `--dry-run` decides under the same locks and rolls back.

**Grants (migration 0009).** `agentguard_policy_admin` gains `SELECT` on `tenants` (resolve the slug), `SELECT` and `UPDATE (status)` on `execution_grants` (`FOR UPDATE` needs an `UPDATE` privilege; `ISSUED → EXPIRED`). Nothing on `refunds`, `orders` writes or `api_credentials`, and no `DELETE`: a revocation cannot cause an effect (tested: 42501 inside a revocation transaction).

**Why the exclusive lock.** It waits for every in-flight T1-T4 / reconciler transaction on the version (they hold the shared lock) and holds back new ones until the sweep commits, so no transaction can authorise or execute under a version that is being revoked, and the sweep sees a stable set of requests.

**T1 shared policy lock.** T1 selects the published version, takes the shared lock (`t1.after_policy_lock`), re-reads the status, and selects once more if it is no longer published; if none is published it keeps the existing fail-closed decision (`deny NO_POLICY`, no version). A T1 that held the lock first commits on the old version and its request is then swept. Since TASK-015 the selection before the lock reads the version **id only**; the document, the hash and the status T1 decides on are read after the lock (see "Policy read under the lock").

**Credential vs authorization revocation (TASK-015, audit finding M06).** Revoking an API key (`python -m agentguard.cli.keys revoke --prefix …`) is a *credential* revocation: the credential is checked on every call, so every new authenticated call with that key is refused (401), including `GET` of its own requests. It does **not** cancel what the key already obtained: a request already `AUTHORIZED` or `PENDING_APPROVAL` keeps its state, may still be approved by a reviewer and executed. To stop those, the operator revokes the *authorization*: `revoke action` (one request) or `revoke policy` (every open request on a version). The key CLI prints this as a fixed one-line hint after every successful revoke (`agentguard.cli.keys.REVOKE_HINT`; it echoes no input). Tested: `tests/integration/test_scope_guard.py::test_i8_…`. An immediate sweep of a credential's pending requests is not offered in v0.1.

**`UNKNOWN` is not revocable.** Whether T4 committed is not known; marking such a request `REVOKED` would record "no effect" when there may have been one. The reconciler resolves it from the grant and refund rows (an expired, unconsumed grant proves no effect) and is the only writer for `UNKNOWN`.

**A `REVOKED` approval seen by T4** stays `FAILED APPROVAL_INTEGRITY_ERROR`, as before. Revocation always expires the `ISSUED` grant in the same transaction as it revokes an `APPROVED` approval, so T4 is refused (`GRANT_NOT_USABLE`) before it reads the approval; T4 can only see a `REVOKED` approval with an `ISSUED` grant if the data was changed outside the code paths, which is an integrity error, not a revocation.

**T2 after a sweep.** The sweep revokes `PENDING` approvals, so a later approve gets 409 `APPROVAL_NOT_PENDING` (approval `REVOKED`). T2's own `POLICY_REVOKED` result now only occurs for a version revoked without the sweep (a direct status update).

**Pause points** (`agentguard.testing.hooks`): `t1.after_policy_lock`, `t2.after_locks`, `t3.after_locks`, `t4.after_locks`, `t4.before_commit`, `reconcile.after_locks`, `revoke.after_policy_lock`, `revoke.after_sweep`. `pause_point(name)` costs one attribute check when nothing is installed. Callbacks can be installed only with `AGENTGUARD_TEST_HOOKS=1` and `AGENTGUARD_ENV=test` (`env`: `dev` | `test` | `prod`, default `dev`); the gateway, the executor and every CLI refuse to start with the hooks flag outside `test`, with a fixed message. A test `Gate` holds a transaction at a point until released and fails after a timeout (10 s by default), so a stuck test fails fast instead of hanging. The integration fixtures set both variables with monkeypatch; compose is unchanged.

**Race outcomes as tested** (`tests/integration/test_revocation.py`, owner-run):
- vs T4, T4 first (paused at `t4.before_commit`): the revocation waits (seen in `pg_stat_activity`); T4 commits `SUCCEEDED` with one refund; the policy is then revoked and the other requests revoked.
- vs T4, revocation first (paused at `revoke.after_sweep`): T4 waits; then it is refused, grant `EXPIRED`, no refund, request `REVOKED`.
- vs T2, T2 first: T2 commits `APPROVED`; its T3 queues behind the waiting exclusive lock, so the sweep revokes the request and the approval; the approve returns 200 with state `REVOKED`, no grant. Revocation first: 409 `APPROVAL_NOT_PENDING`.
- vs T1, T1 first: the request commits on the old version and is swept. Revocation first: T1 re-selects and denies `NO_POLICY`.
- vs the reconciler (both orders): exactly one of them changes the request; the other skips (`RACED`) or finds it final.
- 200-iteration seeded stress (`tests/integration/test_revocation_stress.py`): no `40P01`, at most one refund per request, balances consistent, `CONSUMED` ⇔ `SUCCEEDED`, no `ISSUED` grant on a final request, every chain verifies; lock timeouts are counted, not failures.

### Read-only tools (TASK-013)
**Decision.** A tool registered as `read_only` (`TOOL_SPECS`, `tool_definitions.read_only`, migration 0010; today `orders.read` only) is served by the gateway in its own transaction R, right after T1, and never gets a grant.

**No effect, so no grant.** Grants, fingerprints and the separate executor exist so that an *effect* can only happen once, as authorised, under a service that cannot decide. A read changes nothing, so there is nothing to make single-use. Routing it through T3/T4 would add a state change and a second service for no protection; worse, the executor would need `SELECT` on everything a read can return.

**The policy is still enforced.** T1 decides as for any tool (an out-of-scope, other-tenant or nonexistent order → `deny RESOURCE_OUT_OF_SCOPE` by the non-configurable guard since TASK-015, before any rule; `NO_MATCHING_RULE` before that; no rule `allow`s a read-only tool otherwise). R then takes the shared policy lock and re-checks that the version is still `published` (else `REVOKED POLICY_NOT_PUBLISHED`, nothing read), so a read cannot be served under a version revoked between T1 and R: `revoke policy` either sweeps the `AUTHORIZED` request first or waits for R to commit.

**Same scoping as `get_order`.** R reads with `get_order` as `gateway_app` (tenant and agent subject scopes), the query T1's facts used; an order no longer visible ends `REVOKED ORDER_NOT_VISIBLE`. The result `{id, status, currency, total_minor, refunded_minor}` is returned in the response only: never persisted, never logged, never in an audit payload (`action.read_served` is `{request_id, reason_code}`).

**R, one transaction:** shared policy lock → request `FOR UPDATE` (still `AUTHORIZED`, `effect = allow`, no grant, read-only tool; else refused with no change) → policy status → read → conditional `AUTHORIZED → SUCCEEDED` → `action.read_served` → commit. Pause points `read.after_locks`, `read.before_commit`. A database error → 503 and the request stays `AUTHORIZED`; the reconciler expires it (R5 `DISPATCH_ABANDONED`).

**Database guard.** The 0010 trigger allows `AUTHORIZED → SUCCEEDED` only for a request whose tool is `read_only` and that has no grant (23514 `action_requests_read_only_success`, the owner included); no other transition was added; the downgrade restores the 0006 function. `verify_chain` accepts `action.read_served` only from `AUTHORIZED` and only on a read-only tool's chain, and reports a grant on a read-only tool as `TOOL_KIND_MISMATCH`. T3 refuses a read-only tool (`READ_ONLY_TOOL`, nothing changes); T4 turns a planted grant into `FAILED INTEGRITY_ERROR`.

**Replay (revised in TASK-014).** A replay (same tenant, agent, idempotency key and request hash) returns the stored state only: status 200, the stored request, `result: null`, whatever the stored state (`SUCCEEDED`, `DENIED`, `AUTHORIZED`, `EXPIRED`, `REVOKED`, …). It reads nothing from `orders`, writes no event and changes no state. Status 200 on `POST /v1/actions` is the replay indicator (a new request is 201), so a client can tell "replay, no data" from a new request that was not served. Fresh data needs a **new** idempotency key, which goes through T1 (current policy, shared policy lock, `action.requested`) and R (`action.read_served`). The same key with other arguments stays 409.

*Superseded decision and why.* TASK-013 re-read the order on a replay of a `SUCCEEDED` read, in a read-only transaction under the same scoping, arguing that "the stored decision is replayed; the data is simply current". The external audit of 2026-12-08 (finding **H01**, `docs/audits/2026-12-08_phase3_audit_result.md` §4) showed that a re-read is a new access, not a replay: it evaluated no policy, took no policy lock and wrote no audit event, so after a confirmed `revoke policy` an agent could keep reading fresh data with an old key while a new request was denied. Fixed in TASK-014 by removing the re-read entirely (`ReadStore.reread` and its engine implementation are gone). Rejected alternatives: re-authorising each replay (mixes a historical decision with a new execution under one request id and one audit chain); moving `SUCCEEDED` reads to `REVOKED` on revocation (rewrites history and leaves the bypass for any other policy change).

**No approval rules for read-only tools (TASK-014, finding B03).** A `require_approval` rule whose `tool_is` names a read-only tool is a policy validation error (`approval_for_read_only_tool`, `agentguard.domain.policy`); a stored policy containing one is invalid, so T1 fails closed with `deny POLICY_INVALID` and nothing is read. `allow` and `deny` stay valid for read-only tools. Serving a read after an approval would need its own R-after-T2 path with locks and checks; v0.1 restricts the DSL instead. T3's `READ_ONLY_TOOL` refusal stays as defence in depth.

### Scope, policy lifecycle and policy read under the lock (TASK-015)
External audit 2026-12-08, gate C3: findings H03 (scope optional in the rules) and M06 (policy mutability and cooperative revocation).

**Scope revalidation at the linearization point (PO decision C2 = A).** The tenant/scope guard (ADR-001) runs at the decision, T1. T4 then re-checks, after every lock is held (after `t4.after_locks`) and before any write, that the order belongs to the request's tenant **and** that its customer is still inside the requesting agent's **current** scope. The query is the one T1's facts use (`persistence.orders.get_agent_order`, the same statement object). If it fails: no refund, the grant is not consumed (`ISSUED → EXPIRED`), and the request ends the way T4 already ends a request whose policy is no longer published: `REVOKED`, audit `action.revoked` (T4 shape `{request_id, grant_id, reason_code}` plus `approval_id` when there is one), reason code `RESOURCE_OUT_OF_SCOPE`. The check comes after the grant, request-state, approval, fingerprint and policy checks and before the order and balance checks. The executor needed `SELECT` on `agent_subject_scopes` for this (migration 0011, table-level, like its other reads; nothing else). R already re-reads with the scoped `get_order` and is unchanged.

**T2 and T3 do not check the scope.** Approving and issuing a grant are not effects; T4 is the authority. A scope lost while a request is `PENDING_APPROVAL` or `AUTHORIZED` therefore surfaces at T4 (the approve call returns 200 with `state: REVOKED`, `reason_code: RESOURCE_OUT_OF_SCOPE`).

**Semantics.** Scope is checked at the decision (T1) and again at the authorization's linearization point: T4 for effects, R for reads. Scope rows are read, not locked (the executor cannot row-lock and scope changes take no advisory lock), so a scope change that commits **after** T4's check does not stop that T4: it commits `SUCCEEDED` under the scope valid at its check. This is consistent with contract A. Tested: `tests/integration/test_scope_guard.py` (I5 scope removed while pending approval, I6 removed while T4 is paused at `t4.after_locks`, and a removal while T4 is paused at `t4.before_commit`, which still succeeds).

**Policy version lifecycle (migration 0011).** `trg_policy_versions_immutable` (BEFORE UPDATE OR DELETE, every role, the owner included, like 0008) enforces:

| from | allowed to | content and identity |
|---|---|---|
| `draft` | `draft`, `published` | editable |
| `published` | `published`, `revoked` | frozen; `revoked_at` set only by `published → revoked` |
| `revoked` | `revoked` | frozen, `revoked_at` included |

Frozen means every column except `status` and `revoked_at` (`id`, `tenant_id`, `version`, `document`, `sha256`, `published_at`, and any later column). So `revoked → published`, any change out of `revoked`, `published → draft` and `draft → revoked` are rejected, and a published or revoked version is never deleted; violations raise SQLSTATE 23514, constraint `policy_versions_immutable`. INSERT is not restricted: the seed publishes by inserting a version as `published` (one published version per tenant and the `published_at`/`revoked_at` checks of 0002 still apply). The only status writer in the code paths is `revoke policy` (`published → revoked`), which the table allows. `agentguard_policy_admin` still cannot reach the content columns at all (42501, privileges are checked first). Limit, as for 0008: the owner or a superuser can disable or drop the trigger (deliberate, visible DDL); a malicious DBA is out of scope. A future policy writer (Policy Lab) must publish through these transitions and take the exclusive policy lock.

**Policy read under the lock.** Before TASK-015, T1 loaded the document and hash before taking the shared policy lock and only re-checked the status under it. Now T1 selects the published version's **id only**, takes the shared lock, re-checks the status, then reads the document and hash by id (still `published`) and verifies and decides on that read. The decision's version id and hash are therefore bound to what was read under the lock. T2, T3, T4 and R lock the version and read only its status, never its content, so nothing else changed.

### Cumulative limit, honest errors and the client contract (TASK-017)
External audit 2026-12-08, gate C4: findings M01 (the economic limit was per action, so a refund split into allow-sized pieces never needed approval) and M05 (a 503 claimed "Nothing was recorded" when an earlier transaction of the same call may have committed). Product Owner decision C4 = B: the thresholds apply to the cumulative amount per order (ADR-001).

**Order lock in T1.** For `refund.create`, once the policy is loaded and verified under its shared lock, T1 takes an **exclusive** transaction-level advisory lock on the order: `pg_advisory_xact_lock(0x41474F52 /* "AGOR" */, first 32 bits of the order id)` (`agentguard.persistence.locks.lock_order_exclusive`; its own namespace, so it never collides with the policy lock `0x41475056`). It is taken for any order id in the call, even one outside the tenant or the scope (the guard then denies; locking first answers the same way and reveals nothing). Under it, one statement (READ COMMITTED: one snapshot, taken after the lock) reads the cumulative amount before this request, then T1 evaluates, inserts the request with `cumulative_minor` and commits, releasing the lock. Two T1s on the same order are therefore serialized; T1s on different orders are not, apart from the rare collision of the 32-bit key (it only serializes). With `NO_POLICY`, `POLICY_INTEGRITY_ERROR` or `POLICY_INVALID` no order lock is taken and `cumulative_minor` stays NULL (the request is denied anyway). Other tools take no order lock.

**Lock order (complete):** policy advisory lock (shared; exclusive in `revoke policy`) → order advisory lock (T1 only, exclusive) → `action_requests` row → `approvals` row → `execution_grants` row → `orders` row. T1 holds no row lock while it waits for the order lock (it only inserts its request after it), and nothing else takes the order advisory lock, so a T1 can wait on another T1 but never on a T2/T3/T4/reconciler/revocation that waits on it: no deadlock cycle. `revoke policy` (exclusive policy lock) waits for the T1 holding the shared one, as before.

**Exact T1 query** (`agentguard.persistence.cumulative.T1_CUMULATIVE_BEFORE`, `:states` = `PENDING_APPROVAL, AUTHORIZED, EXECUTING, UNKNOWN`, `:tool_id` = `refund.create`):

```sql
SELECT CAST(
  COALESCE((SELECT o.refunded_minor FROM orders o
            WHERE o.tenant_id = :tenant_id AND o.id = :order_id), 0)
  + COALESCE((SELECT sum(CAST(CAST(r.args_canonical AS jsonb) ->> 'amount_minor' AS bigint))
              FROM action_requests r
              WHERE r.tenant_id = :tenant_id AND r.resource_id = :order_id
                AND r.tool_id = :tool_id AND r.state = ANY(CAST(:states AS text[]))), 0)
  AS bigint) AS cumulative_before
```

T1 adds the call's verified amount and records the sum in `action_requests.cumulative_minor` (migration 0012). The amounts are read from the stored canonical arguments, the same text the executor fingerprints. An order the agent cannot see contributes 0 refunded (the guard denies such a call before any rule).

**Recorded and immutable (0012).** `cumulative_minor bigint NULL`: the value the thresholds saw for a `refund.create` request (NULL for other tools, for requests decided without a loaded policy and for rows from before 0012). `ck_action_requests_cumulative_minor`: NULL, or ≥ 1 on a `refund.create` row. The 0005/0006 guard trigger already freezes every column except `state` and `updated_at`, for every role and the owner (23514 `action_requests_immutable`), and no application role has UPDATE on it (their UPDATE privileges are column-level). The gateway's INSERT/SELECT and the executor's SELECT are table-level, so no grant was added.

**T4 re-check.** Under the order row lock, after the scope, order and currency checks and before the balance check, T4 recomputes the amount before this request and requires `before + amount ≤ recorded cumulative_minor`; greater, a recorded NULL, or a value it could not compute → `FAILED`, reason code `CUMULATIVE_LIMIT_EXCEEDED`, no effect, grant `ISSUED → EXPIRED`, audit `action.failed` with the T4 shape (reason code only, never an amount). "Before" in T4 means **before this request in reservation order**: since TASK-022 (second external review R06) a lower `action_requests.reservation_seq` (migration 0014; until then `(created_at, id)`, but timestamps may tie or step backwards and UUIDs carry no order). The number is drawn from a bigint sequence (CACHE 1, NO CYCLE) by the T1 insert, which runs under the order lock, so reservation order on one order is lock order; it is NOT NULL, UNIQUE and frozen by the guard trigger. The amount before is `orders.refunded_minor` minus the refunds of requests reserved after it, plus the in-flight requests reserved before it (`T4_CUMULATIVE_BEFORE`). This is the **contractual cumulative** of the decision recorded in ROADMAP (2026-12-09); T1's query needs no sequence filter, because under the order lock every existing reservation is earlier. A literal recomputation over every other in-flight request would fail legitimate concurrent fragments: of two allow-band refunds authorized one after the other, the earlier one's T4 would count the later one and fail although its own decision was correct. With the creation-order formula the earlier request is never failed by a later one, and a later request fails only if something created before it grew (a request planted or reinstated outside T1, or a refund applied out of band). Since T1 serializes every insert per order, the check is a defence-in-depth invariant: in normal operation it never fires.

**T4 re-evaluation (TASK-022, second external review R01).** The bound check alone assumed a monotone policy: the DSL allows `amount_gt`/`amount_lte` on any effect, so a cumulative that **fell** (an earlier reservation rejected or expired) could make the same policy stricter, e.g. deny ≤ 1000, require approval 1000–2000, allow > 2000. Right after the bound check (and the balance check before it), still under every lock and at the same `authorized_at`, T4 reads the request's own policy version (`SELECT id, document::text, sha256` by tenant and `policy_version_id`; the version is immutable since 0011 and its shared lock is already held), verifies that the canonical bytes hash to both the stored and the request's recorded sha256, parses it (strict JSON, the loader's 256 KiB limit, `parse_policy`) and evaluates the request's own arguments with the contractual cumulative (`before + amount`) and the facts T4 has just re-checked (tenant and scope). With `allow < require_approval < deny`:
- stricter than the obtained effect → `FAILED`, reason `POLICY_STRICTER_AT_EXECUTION`, no effect, grant `ISSUED → EXPIRED`, nothing refunded, audit `action.failed` (reason code only);
- the same or less strict → T4 goes on as before with the obtained authorization (an approved request still needs, and has, its approval; nothing is relaxed);
- not verifiable (missing version or recorded hash, a different id, a hash mismatch, an unparsable, oversized or invalid document, an evaluation error, a read-only tool) → `FAILED INTEGRITY_ERROR` (`action.integrity_error`), no new reason code.

The pure rule is `agentguard.domain.execution.reevaluate_for_execution`; `decide_execution` takes the locked policy as a required keyword. The lock order is unchanged (policy shared → order advisory → request → approval → grant → order row); only one indexed read is added. The SQL oracle checks the outcome independently (O8: a `POLICY_STRICTER_AT_EXECUTION` failure leaves the request `FAILED`, no refund, no consumed grant).

**Honest 503 (M05).** Every `SQLAlchemyError` that reaches the gateway's global handler answers 503 `DATABASE_UNAVAILABLE` with the fixed detail "The request could not be completed or confirmed. Retry with the same Idempotency-Key to read its outcome; do not create a new request." It no longer claims "Nothing was recorded": a 503 after T1 committed (R or T3 failing, F15) leaves a stored request that a same-key replay returns. In the executor, an `InvariantViolationError` (a conditional update under held locks that did not hit exactly one row, such as the conditional grant consumption; T4 rolled back) is answered with a fixed 503 problem `EXECUTION_NOT_CONFIRMED` ("The execution could not be completed or confirmed."), the exception type logged and nothing else; the gateway, as for any non-200 answer, moves the request to `UNKNOWN`, which the reconciler resolves.

**Client contract** (`agentguard.client.intent`, reference implementation, used by the Phase 4 demo agent): one intent = one Idempotency-Key, generated once and stored with the intent. On 503, any other 5xx, a timeout, a transport error or a 200/201 it cannot verify, the client re-sends **the same key and the same body bytes**, up to N attempts with a fixed backoff, then reports `NotConfirmed` (replay later with the same key). Since TASK-022 (second external review R02) and TASK-027 (closing review F01) a 200/201 is trusted only after exactly these checks: the body is decoded (a body that cannot be decoded, `httpx.DecodingError` or any other `httpx.HTTPError` while it is read, is unconfirmed); it is parsed strictly (`agentguard.domain.strict_json.parse_strict_json`: UTF-8, no duplicate key at any depth, no `NaN`/`Infinity`/`-Infinity`, no fraction, bounded size and depth; canonical form is not required); the document is a JSON object, `id` a string that parses as a UUID, `state` a string in `PUBLIC_STATES` (derived from `ActionState`'s initial states and transitions, so all but `RECEIVED`). Anything that fails is `INVALID_RESPONSE`, retried, never `Recorded`; other fields are not validated. Only httpx's own errors are caught: an unknown exception propagates out of `submit`, so it is never mistaken for an answer, and the orchestrator recovers from it with the same persisted key, never with a new intent. Phase 4 condition (criterion P4-A2): the real example persists the intent, its key and its body outside the model before the first call (ARCHITECTURE, "State semantics for clients"). It never generates a new key for an existing intent. An answer in `UNKNOWN`, `EXECUTING` or `AUTHORIZED` is `OperatorNeeded`: decided, outcome not known; no further call and never a new key (it could refund twice); an operator reconciles. 409 → `Conflict`; any other 4xx → `Rejected` (nothing to retry). Any other state → `Recorded`. See ARCHITECTURE, "State semantics for clients".

### Audit verifier and evidence check (TASK-019, findings M03/M04)
**Problem.** The audit (§9.3) built a well-formed chain that `verify_chain` accepted: two `action.requested`, an `action.approval_requested` on an `allow` request, two grant ids, foreign actor ids, a second terminal event. The verifier compared nothing with the approval, grant and refund rows. The documents also read the equivalences of this ADR (refund ⇔ `SUCCEEDED` ⇔ `CONSUMED`, one event per state change) as database invariants. They are not: the executor role may insert a refund for a `DENIED` request, and the gateway role may move a read to `SUCCEEDED` without an event.

**Decision.**
- `verify_chain(events, current_state, context)` takes the request row's id, agent, tool, version and effect. It checks:
  - cardinality: one `action.requested`, first, matching the row; at most one approval request, grant and terminal event; nothing after the terminal event but `action.execution_refused`;
  - presence by path: `action.approval_requested` on the `require_approval` path only, before any reviewer, grant or T4 event; an `action.grant_issued` before every T4 event;
  - identity links: one request, approval and grant id;
  - actor ids: an agent is the request's agent; a reviewer is the payload's `reviewer_id`; a service is in the event's `service_actors` (kept in `CATALOGUE` next to each `EventSpec`); an operator matches the revoke CLI's pattern;
  - payload value shapes.
- `verify_request_evidence(request, approval, grant, refund, events)` compares the chain with the rows:
  - the ids;
  - refund ⇔ `SUCCEEDED` `refund.create`, with the refund's order, amount and currency equal to the arguments;
  - `CONSUMED` ⇔ `SUCCEEDED` for effectful tools;
  - `APPROVED` for a `SUCCEEDED` `require_approval`.
- `trace --request` runs both and exits 3 on any violation. `trace --correlation` lists events and says it does not verify them.
- Violation codes are fixed; the details never contain values.
- An independent raw-SQL oracle in the integration invariants (O1–O7) re-checks the cross-table equivalences without importing the verifier or the catalogue.

**Scope.** These are detection, not prevention. The equivalences in this ADR are properties of T1–T4, R, the reconciler and revocation under trusted code. A statement outside them that a role's privileges allow is caught after the fact by the trace and the oracle.

The verifier proves consistency, not authenticity: append-only does not stop a role with `INSERT` from appending a false but consistent chain, and SHA-256 binds data without authenticating its writer.

Encapsulated `SECURITY DEFINER` functions, RLS and a hash chain are deferred, with reasons, in `docs/GUARANTEES.md`.

**Legitimate incomplete chains.** `PENDING_APPROVAL`, `AUTHORIZED`, `EXECUTING` and `UNKNOWN` requests verify with no violations.

**Tests.**
- Unit:
  - `tests/unit/test_audit_chain_complete.py`: U1 the §9.3 chain, U2 positive controls, U3 fifteen single defects each with its own code, U4 incomplete chains;
  - `test_audit_evidence.py` (U5);
  - `test_audit_actor_ids.py`;
  - `test_oracle_independence.py`.
- Integration, owner-run: `tests/integration/test_audit_oracle.py` (I1–I3).

### Fault injection (TASK-013)
`docs/FAULT_MATRIX.md` lists F1–F15 (fault, where injected, expected outcome, invariant, test). Faults are injected into the real code path: `Crash` callbacks at pause points (an `SQLAlchemyError`, so every caller takes its real database-error path), test-only httpx transports in front of the real executor app, a failing database login, a test-only audit trigger and a held row lock. A shared invariant check runs after every row.

## Required deterministic tests
- T4 blocked by a test-held lock past `expires_at` → aborts `EXPIRED`, 0 effects (TASK-012).
- Reconciler racing T4 on the same request (a test-held request lock released under both) → exactly one changes the state, 0 effects for an expired grant, the other reports `RACED`/`LOCKED` or a refusal (TASK-011, for `EXECUTING` and `UNKNOWN`).
- Reconciler expires first → late T4 is refused, 0 effects (TASK-011).
- Lost response after T4 committed → the reconciler finds nothing to do, `SUCCEEDED` stays (TASK-011).
- 200-iteration stress mixing T4, approval, revocation and reconciler → no SQLSTATE `40P01`; invariants hold (TASK-012).
- Revocation vs T4 with pause points → exactly one of the two outcomes above (TASK-012, both orders).
- Executor commits, response dropped, gateway timeout handler runs → state remains `SUCCEEDED`.
- Direct illegal transition (`SUCCEEDED → UNKNOWN`) → rejected by trigger.
- Approval expires before T4 → abort `EXPIRED`, 0 effects (implemented in TASK-009 by moving the deadline into the past between T3 and T4; the pause-point variant, deadline moved while T4 holds its locks at `t4.after_locks`, in TASK-012).
- Time contract (TASK-016): grant or approval deadline crossed before T4's check (paused at `t4.after_locks`, real database clock) → `EXPIRED`, 0 effects; crossed after the check (paused at `t4.before_commit`) → `SUCCEEDED`, 1 effect, `consumed_at < expires_at` and a later clock reading past `expires_at`; a late T4 on `UNKNOWN` past the grant expiry → no change, the reconciler resolves it after its grace.
- Revoke CLI → pending and authorized requests `REVOKED`; later approval or T4 rejected; audit event present (TASK-012).
- `executor_app` attempting `UPDATE policy_versions` → permission denied.
- A valid policy whose rules omit the scope conditions → an order of another customer, of another tenant or a nonexistent one is `DENIED RESOURCE_OUT_OF_SCOPE`, identically, for `allow`, `require_approval` (no approval row) and read-only tools (TASK-015).
- Scope removed while `PENDING_APPROVAL`, and while T4 is paused at `t4.after_locks` → `REVOKED RESOURCE_OUT_OF_SCOPE`, grant `EXPIRED`, 0 effects; removed while T4 is paused at `t4.before_commit` → `SUCCEEDED` (TASK-015).
- Content change, `revoked → published` or any change out of `revoked` on `policy_versions` → 23514 `policy_versions_immutable`, the owner included (TASK-015).

Synchronisation uses test-held locks and injectable pause points, not sleeps (except where a real time interval is the subject). Pause points exist only with `AGENTGUARD_TEST_HOOKS=1`, which the app refuses unless `AGENTGUARD_ENV=test`.

## Consequences
- More database-level design than a typical CRUD service; this is the core value of the project and is what the tests demonstrate.
- Guarantee is local and transactional only; no exactly-once claim for external systems.
