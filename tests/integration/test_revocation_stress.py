"""Integration stress test (TASK-012 section 6.9, ADR-002 "200-iteration stress").

Each iteration builds a fresh tenant (order total 7 000 minor units) with two EXECUTING
`allow` requests (1 000 each, ISSUED grants; one grant randomly already expired) and one
PENDING_APPROVAL request (6 000), then starts a seeded random mix of operations at the
same instant (a barrier) on a thread pool:

- 1-3 T4 calls on the first grant, 0-2 on the second (concurrent duplicates);
- approve (T2, then T3 and T4 as the gateway would) or reject, sometimes two at once;
- `revoke action` on a random request and/or `revoke policy`;
- reconciler runs (grace 0).

Invariants checked after every iteration:
- no deadlock (SQLSTATE 40P01) anywhere: raised by T2/T3/T4/revocation, or swallowed by
  the reconciler as LOCKED (its `is_lock_failure` is wrapped to record the SQLSTATE);
- at most one refund per request; `refunded_minor` = sum of refunds <= `total_minor`;
- a refund only for a SUCCEEDED request; grant CONSUMED <=> request SUCCEEDED for
  effectful tools, and no grant ever for read-only tools (TASK-013; the shared checks
  live in tests/integration/invariants.py);
- no ISSUED grant on a final request;
- after a committed policy revocation, no revocable request left on that version;
- every request's audit chain verifies.

Lock timeouts (55P03) are allowed and counted. `AGENTGUARD_STRESS_ITERATIONS` overrides
the default of 200; `AGENTGUARD_STRESS_SEED` replays a run (the seed is printed and is
part of every failure message). The whole test must finish in under 120 s.

Evidence (TASK-021, gate C8): with AGENTGUARD_EVIDENCE_DIR set, the run writes
`stress.json` there (seed, iterations, operations and outcomes per kind, SQLSTATEs seen,
final request states, duration, passed), also when it fails (`tests/stress_evidence.py`).
The CI integration job sets it and uploads the file; the assertions above are unchanged.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import datetime
import os
import random
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from agentguard.auth.principal import Principal
from agentguard.domain.approvals import ReviewReason
from agentguard.persistence import reconcile as reconcile_module
from agentguard.persistence.grants import EngineGrantStore, GrantIssued
from agentguard.persistence.reconcile import run_reconciliation
from agentguard.persistence.revocation import PolicyRevocation
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    DEADLOCK_DETECTED,
    LOCK_NOT_AVAILABLE,
    approval_of,
    approve,
    enable_pause_points,
    executing,
    move_grant_expiry,
    open_requests_on_policy,
    pending_approval,
    reject,
    revoke_action_now,
    revoke_policy_now,
    t4,
)
from tests.integration.services import Tenant, make_reviewer, make_tenant
from tests.stress_evidence import StressEvidence, write_stress_evidence

pytestmark = pytest.mark.integration

DEFAULT_ITERATIONS = 200
TIME_LIMIT_SECONDS = 120.0
BARRIER_TIMEOUT = 10.0
RESULT_TIMEOUT = 30.0
ORDER_TOTAL = 7_000  # less than 1 000 + 1 000 + 6 000: the balance check is exercised


@pytest.fixture(autouse=True)
def _pause_points(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    # No pause point is installed here; the env only mirrors the race tests' process.
    yield from enable_pause_points(monkeypatch)


@dataclass
class Tally:
    """What the operations ran into, over the whole run (thread-safe)."""

    deadlocks: list[str] = field(default_factory=list)
    lock_timeouts: int = 0
    ops: Counter[str] = field(default_factory=Counter)
    # Evidence only (TASK-021, tests/stress_evidence.py): never asserted on.
    outcomes: Counter[str] = field(default_factory=Counter)
    sqlstates: Counter[str] = field(default_factory=Counter)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def lock_failure(self, label: str, error: DBAPIError) -> bool:
        """Record a deadlock or lock timeout; False for any other database error."""
        sqlstate = getattr(error.orig, "sqlstate", None)
        with self._lock:
            if isinstance(sqlstate, str):
                self.sqlstates[sqlstate] += 1
            if sqlstate == DEADLOCK_DETECTED:
                self.deadlocks.append(label)
                return True
            if sqlstate == LOCK_NOT_AVAILABLE:
                self.lock_timeouts += 1
                return True
        return False

    def ran(self, label: str) -> None:
        with self._lock:
            self.ops[label] += 1

    def outcome(self, label: str, result: object) -> None:
        """Evidence: how an operation ended (completed, or the lock failure it hit)."""
        kind = "completed"
        if isinstance(result, DBAPIError):
            sqlstate = getattr(result.orig, "sqlstate", None)
            kind = "deadlock" if sqlstate == DEADLOCK_DETECTED else "lock_timeout"
        with self._lock:
            self.outcomes[f"{label}.{kind}"] += 1


@dataclass(frozen=True)
class Engines:
    admin: Engine
    gateway: Engine
    executor: Engine


@dataclass(frozen=True)
class Scenario:
    tenant: Tenant
    reviewer: Principal
    first: tuple[uuid.UUID, uuid.UUID]  # (request, grant)
    second: tuple[uuid.UUID, uuid.UUID]
    pending: uuid.UUID
    approval_id: uuid.UUID


def _setup(engines: Engines, rng: random.Random) -> Scenario:
    tenant = make_tenant(engines.admin, total_minor=ORDER_TOTAL)
    reviewer = make_reviewer(engines.admin, tenant, "reviewer-1")
    first, first_grant = executing(engines.gateway, tenant)
    second, second_grant = executing(engines.gateway, tenant)
    if rng.random() < 0.5:
        move_grant_expiry(engines.admin, second_grant, -5.0)  # the reconciler's case R3
    pending = pending_approval(engines.gateway, tenant)
    approval_id, _ = approval_of(engines.admin, pending.id)
    return Scenario(
        tenant,
        reviewer,
        (first.id, first_grant),
        (second.id, second_grant),
        pending.id,
        approval_id,
    )


# --- operations -----------------------------------------------------------------------------

Op = tuple[str, Callable[[], object]]


def _approve_and_dispatch(engines: Engines, scenario: Scenario) -> None:
    outcome = approve(engines.gateway, scenario.reviewer, scenario.approval_id)
    if outcome is None or outcome.reason is not ReviewReason.APPROVED:
        return
    # T3 and T4 as the gateway runs them after an approve (without the Dispatcher, which
    # would turn a database error into DISPATCH_FAILED and hide it from the tally).
    issued = EngineGrantStore(engines.gateway).issue(scenario.tenant.tenant_id, scenario.pending)
    if isinstance(issued, GrantIssued):
        t4(engines.executor, issued.grant_id)


def _reconcile(engines: Engines, scenario: Scenario) -> None:
    run_reconciliation(
        engines.admin,
        tenant_slug=scenario.tenant.slug,
        limit=100,
        grace=datetime.timedelta(0),
        dry_run=False,
        emit=lambda _outcome: None,
    )


def _operations(engines: Engines, scenario: Scenario, rng: random.Random) -> list[Op]:
    tenant = scenario.tenant
    ops: list[Op] = []
    for _ in range(rng.randint(1, 3)):
        ops.append(("t4", lambda: t4(engines.executor, scenario.first[1])))
    for _ in range(rng.randint(0, 2)):
        ops.append(("t4", lambda: t4(engines.executor, scenario.second[1])))
    for _ in range(rng.choice((1, 1, 2))):
        if rng.random() < 0.7:
            ops.append(("approve", lambda: _approve_and_dispatch(engines, scenario)))
        else:
            ops.append(
                ("reject", lambda: reject(engines.gateway, scenario.reviewer, scenario.approval_id))
            )
    if rng.random() < 0.5:
        target = rng.choice((scenario.first[0], scenario.second[0], scenario.pending))
        ops.append(("revoke_action", lambda: revoke_action_now(engines.admin, tenant, target)))
    if rng.random() < 0.5:
        ops.append(("revoke_policy", lambda: revoke_policy_now(engines.admin, tenant)))
    if rng.random() < 0.6:
        ops.append(("reconcile", lambda: _reconcile(engines, scenario)))
    rng.shuffle(ops)
    return ops


def _run_concurrently(ops: list[Op], tally: Tally) -> list[object]:
    barrier = threading.Barrier(len(ops), timeout=BARRIER_TIMEOUT)

    def run(label: str, op: Callable[[], object]) -> object:
        barrier.wait()  # start together; a broken barrier fails the test fast
        tally.ran(label)
        try:
            result = op()
        except DBAPIError as error:
            if not tally.lock_failure(label, error):
                raise
            result = error
        tally.outcome(label, result)
        return result

    with ThreadPoolExecutor(max_workers=len(ops)) as pool:
        futures = [pool.submit(run, label, op) for label, op in ops]
        return [future.result(timeout=RESULT_TIMEOUT) for future in futures]


# --- invariants -----------------------------------------------------------------------------


def _rows(admin: Engine, sql: str, **params: Any) -> list[Any]:
    with admin.connect() as connection:
        return list(connection.execute(text(sql), params).all())


def _check_invariants(admin: Engine, scenario: Scenario, policy_revoked: bool) -> None:
    # TASK-013: the shared invariants (tests/integration/invariants.py): at most one
    # refund per request, balance = sum of refunds <= total, refunds only for SUCCEEDED,
    # no ISSUED grant on a final request, CONSUMED <=> SUCCEEDED for effectful tools, no
    # grant ever for read-only tools, every chain verifies.
    assert_global_invariants(admin, scenario.tenant.slug, scenario.tenant.tenant_id)
    if policy_revoked:
        assert open_requests_on_policy(admin, scenario.tenant) == 0, "open request on revoked"


def _final_states(admin: Engine, scenario: Scenario) -> Counter[str]:
    """Evidence only: the iteration's request states after the operations."""
    rows = _rows(
        admin,
        "SELECT state, count(*) AS n FROM action_requests WHERE tenant_id = :t GROUP BY state",
        t=scenario.tenant.tenant_id,
    )
    return Counter({str(row.state): int(row.n) for row in rows})


def _policy_revoked(admin: Engine, scenario: Scenario) -> bool:
    [row] = _rows(
        admin, "SELECT status FROM policy_versions WHERE id = :p", p=scenario.tenant.policy_id
    )
    return bool(row.status == "revoked")


# --- the test -------------------------------------------------------------------------------


def test_stress_mixing_t4_approvals_revocations_and_the_reconciler(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    first_seed_counts: dict[str, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    iterations = int(os.environ.get("AGENTGUARD_STRESS_ITERATIONS", DEFAULT_ITERATIONS))
    seed = int(os.environ.get("AGENTGUARD_STRESS_SEED", random.SystemRandom().randrange(2**32)))
    print(f"stress: seed={seed} iterations={iterations}")
    # Reproducible scheduling from a printed seed, never used for secrets.
    rng = random.Random(seed)  # noqa: S311
    engines = Engines(module_engine, gateway_engine, executor_engine)
    tally = Tally()

    # The reconciler turns lock failures (including deadlocks) into LOCKED skips; record
    # the SQLSTATE before it does, so a deadlock there is not hidden.
    original_is_lock_failure = reconcile_module.is_lock_failure

    def recording_is_lock_failure(error: DBAPIError) -> bool:
        tally.lock_failure("reconcile", error)
        return original_is_lock_failure(error)

    monkeypatch.setattr(reconcile_module, "is_lock_failure", recording_is_lock_failure)

    started = time.monotonic()
    completed = 0
    final_states: Counter[str] = Counter()
    passed = False
    try:
        for iteration in range(iterations):
            context = f"seed={seed} iteration={iteration}"
            try:
                scenario = _setup(engines, rng)
                results = _run_concurrently(_operations(engines, scenario, rng), tally)
                revoked_by_us = any(
                    isinstance(r, PolicyRevocation) and r.policy.value == "revoked" for r in results
                )
                policy_revoked = _policy_revoked(engines.admin, scenario)
                assert policy_revoked == revoked_by_us, "policy status vs revocation outcome"
                assert tally.deadlocks == [], f"deadlock (40P01) in {tally.deadlocks}"
                _check_invariants(engines.admin, scenario, policy_revoked)
            except AssertionError as error:
                raise AssertionError(f"{context}: {error}") from error
            final_states.update(_final_states(engines.admin, scenario))
            completed += 1
        elapsed = time.monotonic() - started

        print(
            f"stress: seed={seed} iterations={iterations} elapsed={elapsed:.1f}s "
            f"lock_timeouts={tally.lock_timeouts} ops={dict(tally.ops)}"
        )
        assert tally.deadlocks == []
        assert elapsed < TIME_LIMIT_SECONDS, (
            f"seed={seed}: {iterations} iterations took {elapsed:.1f}s; lower the default"
        )
        passed = True
    finally:
        # Evidence for CI (TASK-021): written also when the run fails; nothing without
        # AGENTGUARD_EVIDENCE_DIR. It never changes the outcome of the test.
        write_stress_evidence(
            StressEvidence(
                seed=seed,
                iterations=iterations,
                completed_iterations=completed,
                operations=tally.ops,
                outcomes=tally.outcomes,
                sqlstates=tally.sqlstates,
                final_states=final_states,
                duration_seconds=time.monotonic() - started,
                passed=passed,
            )
        )
