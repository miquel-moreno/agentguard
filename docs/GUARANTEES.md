# Guarantees

Updated: 2026-12-09 (TASK-019, external audit findings M03/M04, gate C6).

This page states what AgentGuard v0.1 guarantees, how far each guarantee reaches, and
which tests support it. It replaces the eight claims of the audit request
(`docs/audits/2026-12-08_phase3_audit_request.md` §5), which were worded more strongly
than the code supports. The wording follows the external auditor's §3 assessment
(`docs/audits/2026-12-08_phase3_audit_result.md`).

## What kind of property these are

**Every guarantee below is a property of the service's authorized transactions**: T1
(decide), T2 (review), T3 (issue a grant), T4 (execute), R (serve a read), the
reconciler and the revocation CLI. Each runs as the code in `src/agentguard` wrote it,
under its own role, and assumes that the **gateway, the executor and the database code
are trusted** (`docs/THREAT_MODEL.md`, trust boundaries).

They are **not** properties of every SQL statement that the roles' privileges allow. The
database enforces some invariants on its own: uniqueness, composite tenant foreign keys,
immutable content columns, state-machine triggers, the append-only audit table. It does
not enforce the cross-table equivalences. Two concrete examples, both shown by tests:

- the executor role may `INSERT` a refund that references a `DENIED` request of its
  tenant; the foreign keys check the tenant, not the request's state, tool or arguments
  (`tests/integration/test_audit_oracle.py::test_i1_…`, plant (b));
- the gateway role may move a read-only request from `AUTHORIZED` to `SUCCEEDED` without
  writing an audit event; the 0010 trigger allows the transition and nothing forces the
  event (`tests/integration/test_reads.py`, the 0010 trigger tests, and
  `tests/integration/test_audit_oracle.py::test_i2_…`).

So a bug in a trusted service, or a stolen service login, can create states the
authorized transactions never create. Such states are not prevented. They are
**detected after the fact** by:

- the trace CLI (`python -m agentguard.cli.audit trace --request`), which runs
  `verify_chain` (the events against the request row) and `verify_request_evidence`
  (the events against the approval, grant and refund rows);
- the independent raw-SQL oracle that every owner-run integration scenario runs
  (O1–O9: `agentguard.sql_oracle` since TASK-032, O9 since TASK-044, used by `tests/integration/invariants.py`
  and by the demo oracle `python -m agentguard.demo.oracle`).

Two more limits apply to every guarantee:

- **The audit trail is append-only against the normal roles, but that does not stop
  anyone from inserting false events.** Since 0008 no role, the owner included, can
  `UPDATE`, `DELETE` or `TRUNCATE` `audit_events` without disabling the triggers. Every
  role that writes events has `INSERT`, so it can add a well-formed event that never
  happened. The verifier checks that a chain is complete and consistent with the rows;
  it cannot tell a forged consistent chain from a real one.
- **SHA-256 binds data; it does not authenticate the writer.** The request hash, the
  fingerprint and the policy hash detect a change between two stored copies. Anyone who
  can write both copies can make them agree without breaking SHA-256. They are not a
  signature or a MAC.

## The eight guarantees

### G1 — Local effect at most once per request

**Wording.** For one action request, T4 creates at most one refund. When T4 commits a
successful `refund.create` it creates exactly one, together with the grant consumption,
the request's `SUCCEEDED` state and its `action.executed` event, all in one
transaction. For effectful tools in the authorized transactions: refund row ⇔
`SUCCEEDED` ⇔ grant `CONSUMED`.

**Scope.** Covers the local, transactional refund per request. Does not cover:

- the same business purpose submitted twice under two idempotency keys (two requests,
  two authorizations; the cumulative per-order limit of TASK-017 bounds the total);
- a T4 that commits a refusal or a conclusion without a refund (that is a valid outcome,
  not an effect);
- external systems (no exactly-once claim);
- refund rows written outside T4. `UNIQUE (action_request_id)` still allows at most one
  per request, but the equivalence with `SUCCEEDED` is then broken (M04) and detected by
  the oracle O1/O3/O6 and by the trace (`REFUND_ROW_UNEXPECTED`, `GRANT_STATUS_MISMATCH`).

`orders.read` can be `SUCCEEDED` without a grant or a refund, by design.

**Evidence.**
- `tests/integration/test_execution.py`: `test_twenty_concurrent_calls_with_one_grant_refund_exactly_once`,
  `test_second_call_with_the_same_grant_is_refused`, `test_lost_response_after_commit_keeps_succeeded`.
- `tests/integration/test_faults.py`: F6, F8.
- `tests/integration/test_revocation_stress.py`.
- The oracle O1, O3, O6 and O7 in every scenario.
- `tests/integration/test_audit_oracle.py` I1, plants (a) and (b).

### G2 — The effect uses the authorized arguments

**Wording.** T4 applies the arguments stored with the request, never arguments from the
call. It recomputes the fingerprint from the stored row and compares it with the
request's and the grant's. Content columns are immutable: column privileges for the
roles, guard triggers that bind the owner too.

**Scope.** Holds on the normal path, provided the rows were created by T1 and T3. It is
a binding inside a trusted authority, not an independent authorization: the executor
trusts the stored decision, effect and approval, and the fingerprint is a public SHA-256
(I02). A writer able to fabricate a consistent request and grant is not stopped.
Refund rows not written by T4 can differ from the arguments; the oracle O2 and the trace
detect it (`REFUND_ARGUMENTS_MISMATCH`).

**Evidence.**
- `tests/integration/test_execution.py::test_tampering_fails_closed_with_an_integrity_event`.
- `tests/integration/test_actions.py`: `test_gateway_cannot_change_arguments`,
  `test_trigger_rejects_content_changes_even_for_the_owner`,
  `test_stored_fingerprint_recomputes_from_stored_columns`.
- `tests/integration/test_approvals.py`: argument and approval tampering before T4.
- The oracle O2.
- `tests/integration/test_audit_oracle.py` I1, plant (c).

### G3 — No effect once the authorization is no longer valid

**Wording.** T4 judges validity once, at its linearization point: the single database
clock reading taken after every lock is held (ADR-002 "Time contract", PO decision
C2 = A). It checks:

- the grant is `ISSUED` and unexpired, and the approval is `APPROVED` and unexpired;
- the policy version is still published;
- the agent's scope still covers the order (TASK-015);
- the order's balance and the cumulative per-order limit (TASK-017);
- the outcome of the request's own immutable policy version (id + sha256 verified under
  the lock) for its contractual cumulative is not stricter than the obtained effect
  (TASK-022, second external review R01).

**Contractual cumulative** (exact formula: ADR-002 "T4 re-check"; wording made exact in
TASK-027, closing review F02): refunds already executed **by reservations earlier in
`reservation_seq` order** (`orders.refunded_minor` minus the refunds of later
reservations; a refunded amount that belongs to no request also counts) + amounts of
earlier reservations still in flight (`PENDING_APPROVAL`, `AUTHORIZED`, `EXECUTING`,
`UNKNOWN`) + the request's own amount.

- Example: if a later reservation is paid first, its refund does not count in the
  earlier reservation's prefix.
- It is not an instantaneous global cap. The absolute refundable balance is still
  enforced in T4 (`refunded_minor + amount ≤ total_minor`).
- T1, by contrast, counts every existing reservation and refund on the order, under the
  order lock: all of `orders.refunded_minor` + every in-flight `refund.create`
  reservation on the order + its own amount.

**T4 never executes under a less restrictive outcome than the immutable policy gives for
the contractual cumulative at the linearization point.** A stricter outcome
(`allow < require_approval < deny`) fails the request with `POLICY_STRICTER_AT_EXECUTION`,
without effect; the same or a less strict one executes as obtained and never relaxes it
(an approved request stays an approved one); an evaluation error fails closed
(`INTEGRITY_ERROR`).

The effect and the consumption are atomic after that point. A confirmed policy or
action revocation serialises with T4 through the policy lock and the request lock.
Since TASK-014, a read replay returns the stored state only, never fresh data.

**Scope.** Does not claim "no commit after the deadline": the commit may follow the
deadline by its own latency. Revoking an API key stops new calls, not authorizations
already obtained (T19). It relies on cooperative writers taking the documented locks:
an out-of-protocol change to a policy, approval or scope is not covered (M06; content
edits are blocked by the 0011 trigger).

**Evidence.**
- `tests/integration/test_time_contract.py` (I1–I6).
- `tests/integration/test_revocation.py` (pause-point races in both orders).
- `tests/integration/test_scope_guard.py` (I5, I6).
- `tests/integration/test_cumulative_limit.py` (I8: positive controls of the
  re-evaluation).
- `tests/regressions_db/test_r01_reservation_cancel.py` (R01: a reservation rejected or
  expired under a non-monotone policy), `tests/integration/test_reservation_seq.py`.
- `tests/unit/test_policy_reevaluation.py`; the oracle O8.
- `tests/integration/test_reads.py` (replay after revocation).

### G4 — State changes are audited in the same transaction, on the service's paths

**Wording.** Every request state change made by T1–T4, R, the reconciler or the
revoke CLI is written in the same transaction as exactly one audit event. If the audit
insert fails, the whole transaction rolls back.

`verify_chain` checks a request's chain against its row:

- order and cardinality: exactly one `action.requested`, first; at most one approval
  request, grant and terminal event;
- presence by path: `require_approval` needs its `action.approval_requested`; a T4
  event needs an earlier `action.grant_issued`;
- identity links: the request, approval and grant ids are the same throughout;
- actors and values: actor ids per event and payload value shapes.

`verify_request_evidence` checks the same chain against the approval, grant and refund
rows.

**Scope.** Not a database-wide invariant. A role can change state without an event
(M04, shown for the gateway in I2) or insert a false event; append-only does not
prevent that. The verifiers prove consistency, not authenticity. A read replay changes
nothing and writes no event (TASK-014). v0.1 supports clean installs only: rows
backfilled by migration 0007 (B05) have approvals without an
`action.approval_requested` event.

**Evidence.**
- `tests/integration/test_faults.py`: the three F8 rows.
- `tests/integration/test_audit.py`: every path's chain verifies, the planted stray
  event is reported, the triggers return 23514 / 42501.
- Unit tests U1–U5: `tests/unit/test_audit_chain_complete.py`,
  `tests/unit/test_audit_evidence.py`.
- `tests/integration/test_audit_oracle.py`: I1, I2 and I3.
- The oracle O5 and O6.

### G5 — Tenant isolation at the API

**Wording.** The tenant and the principal come from the credential, never from the
body. Every query after the credential lookup filters by tenant. Composite foreign keys
make cross-tenant rows impossible in the main tables. For actions, approvals and orders,
an object of another tenant looks exactly like an unknown one.

**Scope.** Holds on the API paths examined. There is no RLS: the service logins can
read several tenants, so the correctness of the SQL is part of the boundary, and
isolation is not claimed against a compromised service. A refund proposal for another
tenant's order is answered 201 `DENIED`, not 404. Customer isolation within a tenant
comes from the mandatory scope guard (TASK-015), not from the policy text.

**Evidence.**
- `tests/integration/test_auth.py`.
- `tests/integration/test_actions.py::test_get_is_an_identical_404_outside_the_agent`.
- `tests/integration/test_approvals.py`: the reviewer authorization tests.
- `tests/integration/test_scope_guard.py` (I1–I3).
- `tests/integration/test_reads.py`.

### G6 — Least privilege, as specific DML restrictions

**Wording.**
- The gateway role cannot write refunds or orders.
- The executor role cannot change policies, approvals or request content.
- No application role can `DELETE`.
- The real logins are tested to get 42501 for each of these.
- Every operator CLI's transaction runs under its own role, set as its first statement
  (TASK-020, M07; migration 0013): `audit trace` as `agentguard_auditor` (SELECT on the
  six tables it reads, nothing else), `keys issue | revoke` as `agentguard_key_admin`
  (resolve the principal, insert a credential, set `revoked_at`, append audit events;
  never the key hash after the insert, nothing on orders, refunds, requests, grants,
  approvals or policies), `revoke` as `agentguard_policy_admin`, `reconcile` as
  `agentguard_gateway`, and since TASK-041 `accounts create | disable | reset` as
  `agentguard_console_admin` and `accounts purge` as `agentguard_console_purge`. A refused
  role ends the CLI before anything runs.

**Scope.** These are per-role DML limits, not per-operation or per-row authorization.
Within its grants a role can run any statement, for example the executor's refund for a
`DENIED` request in I1. The operator roles limit each CLI transaction, not the
credential: the CLIs connect as the migration owner, which could `RESET ROLE`; migrations,
`bootstrap-logins` and the seed run as the owner by design. Separate operator logins are
the production step. "No role deletes" describes the application and operator roles,
not the owner.

**Evidence.**
- `tests/integration/test_roles.py` (exact grant inventory, operator roles included).
- `tests/integration/test_operator_roles.py` (the effective role inside each CLI's
  transaction, 42501 for out-of-grant statements, refusal on a real login).
- `tests/unit/test_cli_roles.py` (the role statement is each CLI's first).
- `tests/integration/test_execution.py` (privilege tests as the real logins).
- `tests/integration/test_policy_lifecycle.py`.
- `tests/integration/test_cumulative_limit.py::test_i7_no_app_role_may_update_the_cumulative`.

### G7 — Fail closed: no new effect without a valid authorization

**Wording.** These all deny:

- a missing, tampered or invalid policy, or an evaluation error;
- the scope guard;
- a validity check in T4 that fails.

When the executor cannot be reached or gives an unclear answer, the request becomes
`UNKNOWN`, never a guessed result. A 503 says the call could not be completed **or
confirmed**: an earlier transaction of the same call may already have committed. The
client replays with the same idempotency key (TASK-017).

**Scope.** Fail closed means no new effect without authorization. It does not mean
"every failure leaves nothing behind":

- T1 may have committed before a later failure (F15);
- a crash may leave `AUTHORIZED` or `EXECUTING`, which the reconciler resolves;
- a commit may succeed while its response is lost.

**Evidence.**
- `tests/integration/test_faults.py`: F1–F15.
- `tests/integration/test_honest_errors.py`.
- `tests/integration/test_execution.py`: the timeout and lost-response tests.
- `tests/integration/test_reconcile.py`.

### G8 — No input echo in errors, logs or audit payloads

**Wording.**
- Errors are fixed `problem+json` bodies.
- Logs are fixed text plus the exception type name and a validated or generated
  correlation id. There is no `exc_info` and no exception text, which an AST test
  enforces.
- Uvicorn's access log is replaced by a line that names the route template.
- Audit payload keys are catalogued, and every value has its catalogued shape.

**Scope.** It covers the request-handling paths of both services and the audit trail.
The key CLI deliberately prints a new key once on stdout (operator rule in the README), and
the account CLI a temporary password (operator rule in `DEMO.md`, "Reviewer accounts").
Operator CLIs print ids and operator names. There is no claim about logs that
PostgreSQL, Docker or the host produce.

**Evidence.**
- Unit: `tests/unit/test_log_hygiene.py`, `test_sanitized_logs.py`,
  `test_runtime_logging.py`, `test_audit_payload_values.py`.
- Integration: `tests/integration/test_real_server_logs.py`.
- The payload-value sweep (invariant 8) and the `PAYLOAD_VALUE_INVALID` check in
  `verify_chain`.

## Deferred, with the reason

| Hardening | What it would add | Why not in v0.1 |
|---|---|---|
| Encapsulated SQL functions (`SECURITY DEFINER` business operations with only `EXECUTE` granted) | Cross-table invariants such as "refund ⇒ request `SUCCEEDED`" enforced for every caller of the roles | Large migration of T1–T4, R, the reconciler and revocation. `SECURITY DEFINER` brings its own risks (`search_path`, privilege escalation). The audit (M04) advises against adopting it in a hurry for a claim outside the v0.1 threat model. Detection (oracle + trace) covers the trusted-service model |
| Row-level security | Tenant isolation even against a compromised service login | Out of the v0.1 threat model (trusted services). Needs per-request tenant context in every transaction and a redesign of the cross-tenant lookups that resolve credentials and grants. Not required by the audit for this remediation |
| Audit hash chain or external anchor | Tamper evidence for edits and deletions, including by the owner or a superuser | Planned for v0.2. It would still not stop a writer with `INSERT` from appending false but consistent events, so it does not change G4's scope by itself. The audit says not to introduce it just to pass this gate |

## Where this is enforced and checked

- `agentguard.domain.audit`: `verify_chain`, `verify_request_evidence`, `CATALOGUE`
  (with the service actor ids per event).
- `agentguard.cli.audit`: `trace --request` verifies (exit 3 on any violation);
  `trace --correlation` only lists, and says so on stderr.
- `tests/integration/invariants.py`: `assert_global_invariants` (the chain check through
  the trace, the payload-value sweep and the raw-SQL oracle O1–O9 of
  `agentguard.sql_oracle`).
- `docs/THREAT_MODEL.md` T13, T14 and T24; ADR-002 "Audit verifier and evidence check
  (TASK-019)"; `docs/ARCHITECTURE.md` "Audit trail" and "Guarantees and
  non-guarantees".
