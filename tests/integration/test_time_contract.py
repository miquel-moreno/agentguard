"""Integration: the T4 time contract (TASK-016, external audit 2026-12-08 H02 and B04).

Contract (PO decision C2 = A, ADR-002 "Time contract"): once every lock is held, T4
reads the database clock once (`authorized_at`); the grant, and the approval of a
`require_approval` request, are valid iff `authorized_at < expires_at`. The effect and
the conditional grant consumption (`consumed_at = authorized_at`) are atomic with that
instant. A deadline crossed **before** the check stops the effect; one crossed **after**
the check (while T4 is paused before its commit) does not, and `consumed_at` proves the
authorization happened in time. We do not claim the commit happens before the deadline.
B04: a late T4 on an `UNKNOWN` request never expires it; the reconciler, after its
grace, stays the only writer of `UNKNOWN -> EXPIRED`.

Real code paths and the real database clock: T1-T3 as `gateway_app`, T4 as
`executor_app`, the reconciler as the operator runs it. Deadlines are a few seconds,
computed by the database: a grant's with `move_grant_expiry` right after T3 (the guard
trigger disabled only in that one committed admin transaction, before T4 starts), an
approval's by T1 itself (`approval_ttl_seconds`), which T3 then bounds the grant by.
The waits run on a separate observer connection (`pg_sleep`, `clock_timestamp()`), which
takes no lock T4 holds. Every test ends with a verifying chain and
`assert_global_invariants`.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import datetime
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, text

from agentguard.auth.principal import Principal
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ReviewReason
from agentguard.domain.execution import ReasonCode
from agentguard.executor.service import ExecutionOutcome
from agentguard.persistence.actions import StoredAction, submit_action
from agentguard.persistence.reconcile import ReconcileOutcome, RunSummary, run_reconciliation
from agentguard.testing import hooks
from agentguard.testing.hooks import Gate
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    ALLOW_AMOUNT,
    APPROVAL_AMOUNT,
    approval_of,
    approve,
    assert_valid_chain,
    enable_pause_points,
    events,
    executing,
    issue,
    move_grant_expiry,
    refund_count,
    state,
    succeeded,
    t4,
    unknown,
)
from tests.integration.services import Tenant, make_reviewer, make_tenant, refund_call

pytestmark = pytest.mark.integration

RESULT_TIMEOUT = 30  # seconds; every wait in these tests is bounded
GRANT_SECONDS = 3.0  # a grant deadline this far from the database clock
APPROVAL_TTL_SECONDS = 4  # T1's approval deadline (T3 bounds the grant by it)
WAIT_BOUND_SECONDS = 15.0  # the observer never waits longer than this for a deadline
ORDER_TOTAL = 12_000


# --- fixtures -----------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _pause_points(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from enable_pause_points(monkeypatch)


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=ORDER_TOTAL)


@pytest.fixture
def reviewer(module_engine: Engine, tenant: Tenant) -> Principal:
    return make_reviewer(module_engine, tenant, "reviewer-1")


# --- the observer: a separate connection that never takes a lock T4 holds -----------------


def _clock(observer: Connection) -> datetime.datetime:
    now: datetime.datetime = observer.execute(text("SELECT clock_timestamp()")).scalar_one()
    observer.commit()
    return now


def _wait_past(observer: Connection, deadline: datetime.datetime) -> datetime.datetime:
    """Sleep on the database until its clock is strictly past `deadline`; return that
    reading. Only `pg_sleep` and `clock_timestamp()`: no table, no lock."""
    bound = time.monotonic() + WAIT_BOUND_SECONDS
    while True:
        observer.execute(text("SELECT pg_sleep(0.05)"))
        now = _clock(observer)
        if now > deadline:
            return now
        if time.monotonic() > bound:
            pytest.fail("the database clock did not pass the deadline in time")


# --- reads (superuser, plain SELECT: never blocks on T4's row locks) -----------------------


def _grant(admin: Engine, grant_id: uuid.UUID) -> Any:
    with admin.connect() as connection:
        return connection.execute(
            text(
                "SELECT status, issued_at, expires_at, consumed_at FROM execution_grants "
                "WHERE id = :id"
            ),
            {"id": grant_id},
        ).one()


def _approval_deadline(admin: Engine, request_id: uuid.UUID) -> datetime.datetime:
    with admin.connect() as connection:
        deadline: datetime.datetime = connection.execute(
            text("SELECT expires_at FROM approvals WHERE action_request_id = :r"),
            {"r": request_id},
        ).scalar_one()
    return deadline


def _refunded(admin: Engine, tenant: Tenant) -> int:
    with admin.connect() as connection:
        refunded: int = connection.execute(
            text("SELECT refunded_minor FROM orders WHERE id = :id"), {"id": tenant.order_id}
        ).scalar_one()
    return refunded


def _finish(admin: Engine, tenant: Tenant, request_id: uuid.UUID, expected: ActionState) -> None:
    assert_valid_chain(admin, tenant, request_id, expected)
    assert_global_invariants(admin, tenant.slug, tenant.tenant_id)


# --- the code under test ------------------------------------------------------------------


def _executing_with_short_grant(
    admin: Engine, gateway: Engine, tenant: Tenant
) -> tuple[StoredAction, uuid.UUID, datetime.datetime]:
    """An `allow` request EXECUTING with an ISSUED grant expiring GRANT_SECONDS from the
    database clock, set before T4 starts."""
    action, grant_id = executing(gateway, tenant)
    move_grant_expiry(admin, grant_id, GRANT_SECONDS)
    deadline: datetime.datetime = _grant(admin, grant_id).expires_at
    return action, grant_id, deadline


def _approved_with_short_deadline(
    admin: Engine, gateway: Engine, tenant: Tenant, reviewer: Principal
) -> tuple[StoredAction, uuid.UUID, datetime.datetime]:
    """A `require_approval` request whose approval deadline T1 set APPROVAL_TTL_SECONDS
    from the database clock; approved (T2) and issued (T3, grant bounded by it)."""
    with gateway.begin() as connection:
        action = submit_action(
            connection,
            tenant.agent,
            refund_call(tenant.order_id, APPROVAL_AMOUNT),
            f"it-{uuid.uuid4().hex}",
            uuid.uuid4(),
            approval_ttl_seconds=APPROVAL_TTL_SECONDS,
        ).action
    assert action.state is ActionState.PENDING_APPROVAL
    approval_id, _ = approval_of(admin, action.id)
    reviewed = approve(gateway, reviewer, approval_id)
    assert reviewed is not None and reviewed.reason is ReviewReason.APPROVED
    grant_id = issue(gateway, tenant, action)
    deadline = _approval_deadline(admin, action.id)
    # T3 bounds the grant by the approval: least(issued_at + 30 s, approval.expires_at).
    assert _grant(admin, grant_id).expires_at == deadline
    return action, grant_id, deadline


def _t4_paused_at(
    point: str,
    executor: Engine,
    grant_id: uuid.UUID,
    observer: Connection,
    deadline: datetime.datetime,
) -> tuple[ExecutionOutcome, datetime.datetime, datetime.datetime]:
    """Run T4, hold it at `point`, let the database clock pass `deadline`, release.

    Returns the outcome, the observer's clock while T4 was paused (before the deadline)
    and the observer's clock read after T4 returned."""
    gate = Gate()
    with hooks.installed({point: gate}), ThreadPoolExecutor(1) as pool:
        running = pool.submit(t4, executor, grant_id)
        gate.wait_reached()
        paused_at = _clock(observer)
        assert paused_at < deadline, "T4 reached the pause point after the deadline"
        _wait_past(observer, deadline)
        gate.release()
        outcome: ExecutionOutcome = running.result(timeout=RESULT_TIMEOUT)
    after_release = _clock(observer)
    return outcome, paused_at, after_release


# --- I1: grant deadline crossed before the check -------------------------------------------


def test_i1_grant_deadline_crossed_before_the_check_expires_without_effect(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, grant_id, deadline = _executing_with_short_grant(module_engine, gateway_engine, tenant)

    with module_engine.connect() as observer:
        outcome, _, _ = _t4_paused_at(
            hooks.T4_AFTER_LOCKS, executor_engine, grant_id, observer, deadline
        )

    assert (outcome.decided, outcome.state, outcome.reason_code) == (
        True,
        ActionState.EXPIRED,
        ReasonCode.GRANT_EXPIRED,
    )
    grant = _grant(module_engine, grant_id)
    assert (grant.status, grant.consumed_at, grant.expires_at) == ("EXPIRED", None, deadline)
    assert state(module_engine, action.id) is ActionState.EXPIRED
    assert refund_count(module_engine, tenant.tenant_id) == 0
    assert _refunded(module_engine, tenant) == 0
    _finish(module_engine, tenant, action.id, ActionState.EXPIRED)


# --- I2: approval deadline crossed before the check ----------------------------------------


def test_i2_approval_deadline_crossed_before_the_check_expires_without_effect(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
) -> None:
    action, grant_id, deadline = _approved_with_short_deadline(
        module_engine, gateway_engine, tenant, reviewer
    )

    with module_engine.connect() as observer:
        outcome, _, _ = _t4_paused_at(
            hooks.T4_AFTER_LOCKS, executor_engine, grant_id, observer, deadline
        )

    # The grant's deadline is the approval's (T3), and the grant is judged first: the
    # terminal state is the one of an expired approval today (request and grant
    # EXPIRED, approval left APPROVED: the executor never writes approvals).
    assert (outcome.decided, outcome.state, outcome.reason_code) == (
        True,
        ActionState.EXPIRED,
        ReasonCode.GRANT_EXPIRED,
    )
    grant = _grant(module_engine, grant_id)
    assert (grant.status, grant.consumed_at) == ("EXPIRED", None)
    assert state(module_engine, action.id) is ActionState.EXPIRED
    approval_id, approval_status = approval_of(module_engine, action.id)
    assert approval_status == "APPROVED"
    expired = [e for e in events(module_engine, action.id) if e.event_type == "action.expired"]
    assert [(e.actor_id, e.payload) for e in expired] == [
        (
            "executor",
            {
                "request_id": str(action.id),
                "grant_id": str(grant_id),
                "approval_id": str(approval_id),
                "reason_code": ReasonCode.GRANT_EXPIRED.value,
            },
        )
    ]
    assert refund_count(module_engine, tenant.tenant_id) == 0
    assert _refunded(module_engine, tenant) == 0
    _finish(module_engine, tenant, action.id, ActionState.EXPIRED)


# --- I3: grant deadline crossed after the check, before commit -----------------------------


def test_i3_grant_deadline_crossed_after_the_check_still_commits_authorized_in_time(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, grant_id, deadline = _executing_with_short_grant(module_engine, gateway_engine, tenant)

    with module_engine.connect() as observer:
        outcome, _, after_release = _t4_paused_at(
            hooks.T4_BEFORE_COMMIT, executor_engine, grant_id, observer, deadline
        )

    assert (outcome.decided, outcome.state, outcome.reason_code) == (
        True,
        ActionState.SUCCEEDED,
        ReasonCode.EXECUTED,
    )
    assert refund_count(module_engine, tenant.tenant_id) == 1
    assert _refunded(module_engine, tenant) == ALLOW_AMOUNT
    grant = _grant(module_engine, grant_id)
    assert grant.status == "CONSUMED"
    assert grant.expires_at == deadline
    # Authorized in time (the recorded instant), committed after the deadline.
    assert grant.consumed_at < grant.expires_at
    assert after_release > grant.expires_at
    assert state(module_engine, action.id) is ActionState.SUCCEEDED
    _finish(module_engine, tenant, action.id, ActionState.SUCCEEDED)


# --- I4: approval deadline crossed after the check, before commit --------------------------


def test_i4_approval_deadline_crossed_after_the_check_still_commits_authorized_in_time(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
) -> None:
    action, grant_id, deadline = _approved_with_short_deadline(
        module_engine, gateway_engine, tenant, reviewer
    )

    with module_engine.connect() as observer:
        outcome, _, after_release = _t4_paused_at(
            hooks.T4_BEFORE_COMMIT, executor_engine, grant_id, observer, deadline
        )

    assert (outcome.decided, outcome.state, outcome.reason_code) == (
        True,
        ActionState.SUCCEEDED,
        ReasonCode.EXECUTED,
    )
    assert refund_count(module_engine, tenant.tenant_id) == 1
    assert _refunded(module_engine, tenant) == APPROVAL_AMOUNT
    grant = _grant(module_engine, grant_id)
    assert grant.status == "CONSUMED"
    approval_deadline = _approval_deadline(module_engine, action.id)
    assert approval_deadline == deadline
    assert grant.consumed_at < approval_deadline
    assert after_release > approval_deadline
    assert approval_of(module_engine, action.id)[1] == "APPROVED"
    assert state(module_engine, action.id) is ActionState.SUCCEEDED
    _finish(module_engine, tenant, action.id, ActionState.SUCCEEDED)


# --- I5: B04, a late T4 on UNKNOWN changes nothing; the reconciler decides --------------


def _reconcile(admin: Engine, tenant: Tenant, grace: datetime.timedelta) -> RunSummary:
    outcomes: list[ReconcileOutcome] = []
    summary = run_reconciliation(
        admin,
        tenant_slug=tenant.slug,
        limit=100,
        grace=grace,
        dry_run=False,
        emit=outcomes.append,
    )
    assert summary is not None
    return summary


def test_i5_a_late_t4_on_unknown_past_the_grant_expiry_changes_nothing(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, grant_id = unknown(gateway_engine, executor_engine, tenant)
    move_grant_expiry(module_engine, grant_id, GRANT_SECONDS)
    before = _grant(module_engine, grant_id)
    with module_engine.connect() as observer:
        _wait_past(observer, before.expires_at)

    late = t4(executor_engine, grant_id)

    assert (late.decided, late.state, late.reason_code) == (
        False,
        ActionState.UNKNOWN,
        ReasonCode.GRANT_NOT_USABLE,
    )
    assert state(module_engine, action.id) is ActionState.UNKNOWN
    assert _grant(module_engine, grant_id) == before  # status ISSUED, nothing consumed
    assert before.status == "ISSUED"
    assert refund_count(module_engine, tenant.tenant_id) == 0
    assert _refunded(module_engine, tenant) == 0
    trail = events(module_engine, action.id)
    assert [e.event_type for e in trail][-2:] == [
        "action.outcome_unknown",
        "action.execution_refused",
    ]
    assert trail[-1].payload == {
        "request_id": str(action.id),
        "grant_id": str(grant_id),
        "reason_code": ReasonCode.GRANT_NOT_USABLE.value,
    }
    assert_valid_chain(module_engine, tenant, action.id, ActionState.UNKNOWN)

    # Within its grace the reconciler leaves it alone too.
    within = _reconcile(module_engine, tenant, datetime.timedelta(seconds=3600))
    assert within.resolved == 0
    assert state(module_engine, action.id) is ActionState.UNKNOWN

    # Past its grace it is the one that resolves it, as before TASK-016.
    grace = datetime.timedelta(seconds=1)
    with module_engine.connect() as observer:
        _wait_past(observer, before.expires_at + grace)
    past = _reconcile(module_engine, tenant, grace)
    assert (past.resolved, past.anomalies) == (1, 0)
    assert state(module_engine, action.id) is ActionState.EXPIRED
    assert _grant(module_engine, grant_id).status == "EXPIRED"
    assert refund_count(module_engine, tenant.tenant_id) == 0
    expired = [e for e in events(module_engine, action.id) if e.event_type == "action.expired"]
    assert [(e.actor_id, e.payload["reason_code"]) for e in expired] == [
        ("reconciler", "RECONCILED_NO_EFFECT")
    ]
    _finish(module_engine, tenant, action.id, ActionState.EXPIRED)


# --- I6: the normal path records the authorization instant ----------------------------------


def test_i6_a_normal_t4_records_the_authorization_instant_as_consumed_at(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action = succeeded(gateway_engine, executor_engine, tenant)

    with module_engine.connect() as connection:
        grant_id: uuid.UUID = connection.execute(
            text("SELECT id FROM execution_grants WHERE action_request_id = :r"), {"r": action.id}
        ).scalar_one()
    grant = _grant(module_engine, grant_id)
    assert grant.status == "CONSUMED"
    assert grant.consumed_at is not None
    assert grant.issued_at <= grant.consumed_at < grant.expires_at
    assert refund_count(module_engine, tenant.tenant_id) == 1
    _finish(module_engine, tenant, action.id, ActionState.SUCCEEDED)


def test_i6_consumed_at_is_read_after_every_lock_is_held(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    # Pause T4 at t4.after_locks: the recorded instant is later than any clock reading
    # taken while T4 already held its locks, and earlier than the commit.
    action, grant_id = executing(gateway_engine, tenant)
    gate = Gate()
    with module_engine.connect() as observer:
        with hooks.installed({hooks.T4_AFTER_LOCKS: gate}), ThreadPoolExecutor(1) as pool:
            running = pool.submit(t4, executor_engine, grant_id)
            gate.wait_reached()
            paused_at = _clock(observer)
            gate.release()
            outcome: ExecutionOutcome = running.result(timeout=RESULT_TIMEOUT)
        after = _clock(observer)

    assert (outcome.state, outcome.reason_code) == (ActionState.SUCCEEDED, ReasonCode.EXECUTED)
    grant = _grant(module_engine, grant_id)
    assert paused_at < grant.consumed_at < after
    assert grant.issued_at <= grant.consumed_at < grant.expires_at
    _finish(module_engine, tenant, action.id, ActionState.SUCCEEDED)
