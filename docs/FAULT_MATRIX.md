# Fault-injection matrix

Updated: 2026-12-08 (TASK-013). Tests: `tests/integration/test_faults.py` unless named
otherwise; helpers in `tests/integration/faults.py`. Owner-run only
(`sudo docker compose --profile test run --rm tests`).

**How faults are injected.** Only into the real code path, never by replacing it:

- **Crash**: `agentguard.testing.hooks.Crash` installed at a named pause point. It raises
  `InjectedCrashError`, a `SQLAlchemyError`, inside the open transaction at that exact
  step, so every caller takes its real database-error path: gateway 503, executor 503,
  dispatcher `DISPATCH_FAILED`, CLIs exit 1. Pause points only work with
  `AGENTGUARD_ENV=test` and `AGENTGUARD_TEST_HOOKS=1`.
- **Executor fakes**: the gateway's real `HttpExecutorClient` with a test-only httpx
  transport. `ExecutorBridge` hands each request to the real executor app in process,
  optionally without its `Authorization` header. `FailingTransport` raises a connect
  error or a read timeout, or answers 502 or a malformed body, and never reaches T4.
- **Database**: a `gateway_app` engine with a wrong password; a test-only trigger on
  `audit_events` that raises for one event type, created and dropped by the superuser;
  a request row held `FOR UPDATE` by the superuser for the whole executor call.
- **No sleeps.** Time only passes where expiry is the subject: grant and approval
  deadlines are moved into the past by the superuser, and F10 waits for the real 5 s
  `lock_timeout`.

**Shared invariants.** `assert_global_invariants` (`tests/integration/invariants.py`)
runs after every row, every end-to-end scenario and every stress iteration:

1. at most one refund per request;
2. `refunded_minor` equals the sum of the refunds and is at most `total_minor`;
3. a refund exists only for a `SUCCEEDED` request;
4. no `ISSUED` grant on a final request;
5. for effectful tools, grant `CONSUMED` if and only if the request is `SUCCEEDED`;
6. a read-only tool never has a grant;
7. every request chain of the tenant verifies (`verify_chain`, the same check as
   `agentguard.cli.audit trace`).

| # | Fault | Where injected | Expected outcome | Invariant proven | Test |
|---|---|---|---|---|---|
| F1 | Database unavailable at T1 | `get_action_store` overridden with an engine for `gateway_app` that has a wrong password | 503 `DATABASE_UNAVAILABLE`, no request row, no event, executor never called | Fail closed before any effect; no state without its event | `test_f1_database_unavailable_at_t1_is_503_with_nothing_recorded` |
| F2 | Crash inside T1 after the request, approval and events were inserted | `Crash` at `t1.before_commit` | 503; no request, approval or event; the same Idempotency-Key then works as a new request | T1 is atomic; the key was never consumed | `test_f2_crash_inside_t1_before_commit_persists_nothing` |
| F3 | Database error at T3 (after an approve, and after an allow) | `Crash` at `t3.after_locks` | `AUTHORIZED`, no grant, `DISPATCH_FAILED` (approve body) or state `AUTHORIZED` (allow); the reconciler then sets `EXPIRED` `DISPATCH_ABANDONED`, the approval stays `APPROVED` | No grant without T3's commit; abandoned dispatches end without effect | `test_f3_crash_in_t3_after_approve_leaves_authorized_without_grant_then_reconciled`, `test_f3_crash_in_t3_after_an_allow_reports_authorized` |
| F4 | Gateway dies after T3, before calling the executor | T1 and T3 run directly, the executor is never called | `EXECUTING` with an `ISSUED` grant; the reconciler skips it while the grant is valid, then sets `EXPIRED` `RECONCILED_NO_EFFECT`; a late T4 is refused (`GRANT_NOT_USABLE`); no refund | An expired grant can never produce an effect | `test_f4_gateway_dies_after_t3_executing_until_reconciled_and_never_executed` |
| F5 | Executor unreachable, timeout, 5xx, malformed response | `FailingTransport` (connect error, read timeout, 502, `{"grant_id": 1}`) | `UNKNOWN` with an `outcome_unknown` event, grant `ISSUED`, called exactly once (no retry); the reconciler sets `EXPIRED` after the grant expires; no refund | A lost answer is never a guess; no blind retries | `test_f5_executor_failures_are_unknown_then_reconciled_without_effect[unreachable,timeout,5xx,malformed]` |
| F6 | Crash inside T4 after the refund row, the balance update and the grant consumption | `Crash` at `t4.before_commit`, real executor app over HTTP | Executor 503, everything rolled back: no refund, balance unchanged, grant `ISSUED`; gateway `UNKNOWN`; the reconciler then sets `EXPIRED` | The effect and grant consumption are atomic in T4 | `test_f6_crash_inside_t4_before_commit_rolls_the_effect_back` |
| F7 | Response lost after T4 committed | `InProcessExecutor.fail_after` (existing tests) | `SUCCEEDED`, exactly one refund, no `outcome_unknown` event; the reconciler changes nothing | Never `UNKNOWN` over a committed effect | `tests/integration/test_reconcile.py::test_a_lost_response_after_commit_stays_succeeded_and_needs_nothing`, `tests/integration/test_execution.py::test_lost_response_after_commit_keeps_succeeded` |
| F8 | Audit insert fails in T4, T2 and the reconciler | Test-only `BEFORE INSERT` trigger on `audit_events` raising for `action.executed`, `action.approved` or `action.expired` | T4: executor 503, no refund, grant `ISSUED`, gateway `UNKNOWN`, then reconciled. T2: 503, approval `PENDING`, request `PENDING_APPROVAL`, no grant. Reconciler: exit 1 and the request stays `AUTHORIZED`; a second run after the trigger is dropped succeeds | No state change and no effect without its audit event | `test_f8_audit_failure_in_t4_rolls_back_the_effect`, `test_f8_audit_failure_in_t2_changes_nothing`, `test_f8_audit_failure_in_the_reconciler_changes_nothing` |
| F9 | Policy hash tampered | Superuser sets `policy_versions.sha256` to zeros (since 0011 with the lifecycle trigger disabled for that one statement inside its own transaction: deliberate out-of-protocol corruption, TASK-015) | 201 `DENIED` `POLICY_INTEGRITY_ERROR`, no grant, executor never called | A policy that fails its integrity check never allows | `test_f9_a_tampered_policy_denies_with_an_integrity_error` |
| F10 | Lock timeout in T4 | `HoldingRequestLock` holds the request row `FOR UPDATE` during the executor call, past `executor_app`'s 5 s `lock_timeout` | Executor 503 (55P03, rolled back), gateway `UNKNOWN`, grant `ISSUED`, no refund; the reconciler then sets `EXPIRED` | A lock wait never blocks forever and never half-applies | `test_f10_t4_lock_timeout_is_unknown_without_effect_then_reconciled` |
| F11 | Lock timeout in a revocation | A revocation waiting past its 5 s `lock_timeout` (existing test) | Exit 1, nothing changed | A revocation is all or nothing | `tests/integration/test_revocation.py::test_a_revocation_waiting_past_its_lock_timeout_changes_nothing_exit_1` |
| F12 | Crash in `revoke policy` after the sweep | `Crash` at `revoke.after_sweep` | Exit 1; the policy stays `published`, requests, approvals and grants are unchanged, no event; a rerun revokes everything | Policy and request revocation commit together or not at all | `test_f12_crash_after_the_sweep_leaves_the_policy_and_requests_untouched` |
| F13 | Crash in the reconciler after its locks | `Crash` at `reconcile.after_locks` | Exit 1; the candidate stays `AUTHORIZED` with no new event; a rerun resolves it | One transaction per candidate, nothing half-applied | `test_f13_crash_in_the_reconciler_rolls_the_candidate_back_exit_1` |
| F14 | Executor token wrong or missing | `HttpExecutorClient` with a wrong token, or `ExecutorBridge(drop_authorization=True)` | Executor 401 with no database access and no event; gateway `UNKNOWN`; reconciled to `EXPIRED`; no refund | Only the gateway can reach T4; a refusal is never read as success | `test_f14_a_bad_service_token_is_401_no_change_and_the_gateway_says_unknown[wrong,missing]` |
| F15 | Crash inside R (read-only tool) before commit | `Crash` at `read.before_commit` | 503 with no result and no order data; the request stays `AUTHORIZED` with only `action.requested`; the reconciler sets `EXPIRED` `DISPATCH_ABANDONED`; a replay then reports `EXPIRED` with `result: null`; never a grant | A read is only reported when R committed; a read-only tool never gets a grant | `test_f15_crash_inside_r_is_503_without_result_then_reconciled` |

The DB-free counterparts are in `tests/unit/test_hooks.py` (a `Crash` at a point rolls
back the open transaction) and `tests/unit/test_read_only.py` (a crash inside R rolls
back and returns no result).
