"""Integration: the reconciler (T-011) against real requests, grants and approvals.

The code under test runs as the real logins: T1-T3 as `gateway_app`, T4 as
`executor_app` (in-process executor), the reviewer API through the gateway app, and the
reconciler through its CLI / persistence entry points with the admin engine, exactly as
the operator runs it (every reconciler transaction drops to `agentguard_gateway`). The
superuser (`module_engine`) otherwise only sets up isolated tenants and tampers: it
moves grant expiries, request `updated_at` and approval deadlines into the past (each
guard trigger disabled only inside that one committed admin transaction) and plants a
refund for the anomaly case.

Every reconciler run here is limited to the test's own tenant (`--tenant`), so tests do
not see each other's candidates. The last test sweeps every request the reconciler
touched in this module's database, so it must stay last in the file.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import datetime
import json
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import DBAPIError

from agentguard.api.dispatch import Dispatcher
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.cli import audit as audit_cli
from agentguard.cli import reconcile as reconcile_cli
from agentguard.cli.keys import issue_key
from agentguard.config import Settings
from agentguard.domain.actions import ActionState
from agentguard.domain.execution import ReasonCode
from agentguard.executor.client import UnavailableCode
from agentguard.executor.service import EngineExecutionStore, ExecutionOutcome
from agentguard.main import create_app
from agentguard.persistence.actions import StoredAction, submit_action
from agentguard.persistence.grants import EngineGrantStore, GrantIssued, GrantRefused
from agentguard.persistence.reconcile import (
    ReconcileOutcome,
    RunSummary,
    reconciler_transaction,
    run_reconciliation,
)
from agentguard.seed import seed_id
from tests.integration.dbutil import INSUFFICIENT_PRIVILEGE, expect_sqlstate
from tests.integration.services import (
    InProcessExecutor,
    Tenant,
    make_reviewer,
    make_tenant,
    refund_call,
)

pytestmark = pytest.mark.integration

ALLOW_AMOUNT = 1_000  # demo policy: <= 5000 allow
APPROVAL_AMOUNT = 6_000  # 5001-20000 require_approval
DENY_AMOUNT = 30_000  # above 20000 deny
LOCK_NOT_AVAILABLE = "55P03"

GRACE_0 = ("--grace-seconds", "0")
GRACE_60 = ("--grace-seconds", "60")

_DISABLE_GRANT_GUARD = "ALTER TABLE execution_grants DISABLE TRIGGER trg_execution_grants_guard"
_ENABLE_GRANT_GUARD = "ALTER TABLE execution_grants ENABLE TRIGGER trg_execution_grants_guard"
_DISABLE_REQUEST_GUARD = "ALTER TABLE action_requests DISABLE TRIGGER trg_action_requests_guard"
_ENABLE_REQUEST_GUARD = "ALTER TABLE action_requests ENABLE TRIGGER trg_action_requests_guard"
_DISABLE_APPROVAL_GUARD = "ALTER TABLE approvals DISABLE TRIGGER trg_approvals_guard"
_ENABLE_APPROVAL_GUARD = "ALTER TABLE approvals ENABLE TRIGGER trg_approvals_guard"


# --- fixtures -----------------------------------------------------------------------------


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=12_000)


@pytest.fixture
def reviewer(module_engine: Engine, tenant: Tenant) -> Principal:
    return make_reviewer(module_engine, tenant, "reviewer-1")


@pytest.fixture
def api(gateway_engine: Engine, executor_engine: Engine) -> Iterator[TestClient]:
    executor = InProcessExecutor(executor_engine)
    settings = Settings(database_url=gateway_engine.url.render_as_string(hide_password=False))
    with TestClient(create_app(settings, executor_client=executor)) as client:
        yield client


# --- helpers: the code under test ---------------------------------------------------------


def _submit(gateway_engine: Engine, principal: Principal, order_id: uuid.UUID, amount: int) -> Any:
    """T1 as gateway_app; returns the committed request."""
    with gateway_engine.begin() as connection:
        result = submit_action(
            connection,
            principal,
            refund_call(order_id, amount),
            f"it-{uuid.uuid4().hex}",
            uuid.uuid4(),
        )
    action: StoredAction = result.action
    return action


def _authorized(gateway_engine: Engine, tenant: Tenant) -> StoredAction:
    action: StoredAction = _submit(gateway_engine, tenant.agent, tenant.order_id, ALLOW_AMOUNT)
    assert action.state is ActionState.AUTHORIZED
    return action


def _executing(gateway_engine: Engine, tenant: Tenant) -> tuple[StoredAction, uuid.UUID]:
    """T1 + T3: EXECUTING with an ISSUED grant; the executor is never called."""
    action = _authorized(gateway_engine, tenant)
    issued = EngineGrantStore(gateway_engine).issue(tenant.tenant_id, action.id)
    assert isinstance(issued, GrantIssued), issued
    return action, issued.grant_id


def _unknown(
    gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> tuple[StoredAction, uuid.UUID]:
    """T1 + T3, then the executor times out before T4: UNKNOWN, grant ISSUED."""
    executor = InProcessExecutor(executor_engine)
    executor.fail_before = UnavailableCode.TIMEOUT
    action = _authorized(gateway_engine, tenant)
    result = Dispatcher(EngineGrantStore(gateway_engine), executor).dispatch(
        tenant.tenant_id, action
    )
    assert result.state is ActionState.UNKNOWN
    [grant_id] = executor.calls
    return action, grant_id


def _succeeded_with_lost_response(
    gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> StoredAction:
    executor = InProcessExecutor(executor_engine)
    executor.fail_after = UnavailableCode.TIMEOUT  # T4 commits, then the response is lost
    action = _authorized(gateway_engine, tenant)
    result = Dispatcher(EngineGrantStore(gateway_engine), executor).dispatch(
        tenant.tenant_id, action
    )
    assert result.state is ActionState.SUCCEEDED
    return action


def _pending_approval(gateway_engine: Engine, tenant: Tenant) -> StoredAction:
    action: StoredAction = _submit(gateway_engine, tenant.agent, tenant.order_id, APPROVAL_AMOUNT)
    assert action.state is ActionState.PENDING_APPROVAL
    return action


def _t4(executor_engine: Engine, grant_id: uuid.UUID) -> ExecutionOutcome:
    return EngineExecutionStore(executor_engine).execute(grant_id)


def _reconcile(
    admin: Engine, slug: str, capsys: pytest.CaptureFixture[str], *options: str
) -> tuple[int, list[dict[str, Any]], dict[str, Any] | None, str]:
    """Run the CLI for one tenant: (exit code, outcome lines, summary line, stderr)."""
    capsys.readouterr()  # drop anything printed before
    code = reconcile_cli.main(["run", "--tenant", slug, *options], engine=admin)
    captured = capsys.readouterr()
    lines = [json.loads(line) for line in captured.out.splitlines()]
    if not lines:
        return code, [], None, captured.err
    *outcomes, summary = lines
    return code, outcomes, summary, captured.err


def _summary(resolved: int = 0, skipped: int = 0, anomalies: int = 0, dry: bool = False) -> Any:
    return {"resolved": resolved, "skipped": skipped, "anomalies": anomalies, "dry_run": dry}


def _resolved(
    request_id: uuid.UUID, slug: str, from_state: ActionState, reason: str
) -> dict[str, Any]:
    return {
        "request_id": str(request_id),
        "tenant": slug,
        "from_state": from_state.value,
        "to_state": "EXPIRED",
        "result": "resolved",
        "reason_code": reason,
    }


# --- helpers: the superuser (setup, tampering, observation) -------------------------------


def _as_admin(admin: Engine, *statements: str, **params: Any) -> None:
    with admin.begin() as connection:
        for statement in statements:
            connection.execute(text(statement), params)


def _expire_grant(admin: Engine, grant_id: uuid.UUID, seconds_ago: int = 5) -> None:
    _as_admin(
        admin,
        _DISABLE_GRANT_GUARD,
        "UPDATE execution_grants SET "
        "issued_at = clock_timestamp() - make_interval(secs => :ago + 30), "
        "expires_at = clock_timestamp() - make_interval(secs => :ago) WHERE id = :id",
        _ENABLE_GRANT_GUARD,
        id=grant_id,
        ago=seconds_ago,
    )


def _age_request(admin: Engine, request_id: uuid.UUID) -> None:
    """Move `updated_at` ten minutes back (the guard would reset it on any update)."""
    _as_admin(
        admin,
        _DISABLE_REQUEST_GUARD,
        "UPDATE action_requests SET updated_at = clock_timestamp() - interval '10 minutes' "
        "WHERE id = :id",
        _ENABLE_REQUEST_GUARD,
        id=request_id,
    )


def _expire_approval(admin: Engine, request_id: uuid.UUID) -> uuid.UUID:
    approval_id: uuid.UUID = _scalar(
        admin, "SELECT id FROM approvals WHERE action_request_id = :r", r=request_id
    )
    _as_admin(
        admin,
        _DISABLE_APPROVAL_GUARD,
        "UPDATE approvals SET created_at = clock_timestamp() - interval '10 minutes', "
        "expires_at = clock_timestamp() - interval '1 second' WHERE id = :id",
        _ENABLE_APPROVAL_GUARD,
        id=approval_id,
    )
    return approval_id


def _scalar(engine: Engine, sql: str, **params: Any) -> Any:
    with engine.connect() as connection:
        return connection.execute(text(sql), params).scalar_one()


def _state(admin: Engine, request_id: uuid.UUID) -> ActionState:
    return ActionState(
        _scalar(admin, "SELECT state FROM action_requests WHERE id = :id", id=request_id)
    )


def _grant_status(admin: Engine, grant_id: uuid.UUID) -> str:
    status: str = _scalar(admin, "SELECT status FROM execution_grants WHERE id = :id", id=grant_id)
    return status


def _refund_count(admin: Engine, tenant_id: uuid.UUID) -> int:
    count: int = _scalar(admin, "SELECT count(*) FROM refunds WHERE tenant_id = :t", t=tenant_id)
    return count


def _events(admin: Engine, request_id: uuid.UUID) -> list[Any]:
    with admin.connect() as connection:
        return list(
            connection.execute(
                text(
                    "SELECT event_type, actor_type, actor_id, payload FROM audit_events "
                    "WHERE payload->>'request_id' = :r ORDER BY id"
                ),
                {"r": str(request_id)},
            ).all()
        )


def _audit_count(admin: Engine) -> int:
    count: int = _scalar(admin, "SELECT count(*) FROM audit_events")
    return count


def _assert_valid_chain(
    admin: Engine,
    slug: str,
    request_id: uuid.UUID,
    expected_state: ActionState,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """verify_chain finds nothing and the trace CLI exits 0."""
    with admin.connect() as connection:
        trace = audit_cli.trace_request(connection, slug, request_id)
    assert trace is not None and trace.verdict is not None
    assert trace.verdict.current_state is expected_state
    assert trace.verdict.violations == ()
    capsys.readouterr()
    code = audit_cli.main(["trace", "--tenant", slug, "--request", str(request_id)], engine=admin)
    captured = capsys.readouterr()
    assert (code, captured.err) == (0, "")


def _reconciler_event(admin: Engine, request_id: uuid.UUID) -> Any:
    [event] = [e for e in _events(admin, request_id) if e.actor_id == "reconciler"]
    assert event.actor_type == "service"
    return event


# --- 1. executor timeout -> UNKNOWN -------------------------------------------------------


def test_unknown_is_left_alone_while_the_grant_is_valid_then_expired_without_effect(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action, grant_id = _unknown(gateway_engine, executor_engine, tenant)

    # The grant is still valid: T4 could in principle still be judged, so no change.
    assert _reconcile(module_engine, tenant.slug, capsys, *GRACE_0) == (0, [], _summary(), "")
    assert _state(module_engine, action.id) is ActionState.UNKNOWN
    assert _grant_status(module_engine, grant_id) == "ISSUED"

    _expire_grant(module_engine, grant_id)
    code, outcomes, summary, err = _reconcile(module_engine, tenant.slug, capsys, *GRACE_0)

    assert (code, err) == (0, "")
    assert outcomes == [
        _resolved(action.id, tenant.slug, ActionState.UNKNOWN, "RECONCILED_NO_EFFECT")
    ]
    assert summary == _summary(resolved=1)
    assert _state(module_engine, action.id) is ActionState.EXPIRED
    assert _grant_status(module_engine, grant_id) == "EXPIRED"
    assert _refund_count(module_engine, tenant.tenant_id) == 0
    event = _reconciler_event(module_engine, action.id)
    assert event.event_type == "action.expired"
    assert event.payload == {
        "request_id": str(action.id),
        "grant_id": str(grant_id),
        "reason_code": "RECONCILED_NO_EFFECT",
    }
    assert [e.event_type for e in _events(module_engine, action.id)] == [
        "action.requested",
        "action.grant_issued",
        "action.outcome_unknown",
        "action.expired",
    ]
    _assert_valid_chain(module_engine, tenant.slug, action.id, ActionState.EXPIRED, capsys)

    # A second run changes nothing.
    events_before = _audit_count(module_engine)
    assert _reconcile(module_engine, tenant.slug, capsys, *GRACE_0) == (0, [], _summary(), "")
    assert _audit_count(module_engine) == events_before

    # The executor called with that grant afterwards refuses it: no effect.
    late = _t4(executor_engine, grant_id)
    assert (late.decided, late.reason_code) == (False, ReasonCode.GRANT_NOT_USABLE)
    assert _state(module_engine, action.id) is ActionState.EXPIRED
    assert _refund_count(module_engine, tenant.tenant_id) == 0
    _assert_valid_chain(module_engine, tenant.slug, action.id, ActionState.EXPIRED, capsys)


# --- 2. lost response after T4 committed --------------------------------------------------


def test_a_lost_response_after_commit_stays_succeeded_and_needs_nothing(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = _succeeded_with_lost_response(gateway_engine, executor_engine, tenant)

    assert _reconcile(module_engine, tenant.slug, capsys, *GRACE_0) == (0, [], _summary(), "")
    assert _state(module_engine, action.id) is ActionState.SUCCEEDED
    assert _refund_count(module_engine, tenant.tenant_id) == 1
    assert all(e.actor_id != "reconciler" for e in _events(module_engine, action.id))


# --- 3. stuck EXECUTING -------------------------------------------------------------------


def test_stuck_executing_with_an_expired_grant_is_expired_after_the_grace(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action, grant_id = _executing(gateway_engine, tenant)
    _expire_grant(module_engine, grant_id, seconds_ago=5)

    # Expired 5 s ago: a 60 s grace has not elapsed.
    assert _reconcile(module_engine, tenant.slug, capsys, *GRACE_60) == (0, [], _summary(), "")
    assert _state(module_engine, action.id) is ActionState.EXECUTING

    code, outcomes, summary, _ = _reconcile(module_engine, tenant.slug, capsys, *GRACE_0)

    assert code == 0
    assert outcomes == [
        _resolved(action.id, tenant.slug, ActionState.EXECUTING, "RECONCILED_NO_EFFECT")
    ]
    assert summary == _summary(resolved=1)
    assert _state(module_engine, action.id) is ActionState.EXPIRED
    assert _grant_status(module_engine, grant_id) == "EXPIRED"
    assert _refund_count(module_engine, tenant.tenant_id) == 0
    assert [e.event_type for e in _events(module_engine, action.id)] == [
        "action.requested",
        "action.grant_issued",
        "action.expired",
    ]
    _assert_valid_chain(module_engine, tenant.slug, action.id, ActionState.EXPIRED, capsys)


# --- 4. AUTHORIZED without a grant --------------------------------------------------------


def test_authorized_without_a_grant_is_expired_and_never_dispatched_later(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = _authorized(gateway_engine, tenant)  # T1 allow, no dispatch

    assert _reconcile(module_engine, tenant.slug, capsys, *GRACE_60) == (0, [], _summary(), "")
    assert _state(module_engine, action.id) is ActionState.AUTHORIZED

    _age_request(module_engine, action.id)
    code, outcomes, summary, _ = _reconcile(module_engine, tenant.slug, capsys, *GRACE_60)

    assert code == 0
    assert outcomes == [
        _resolved(action.id, tenant.slug, ActionState.AUTHORIZED, "DISPATCH_ABANDONED")
    ]
    assert summary == _summary(resolved=1)
    assert _state(module_engine, action.id) is ActionState.EXPIRED
    event = _reconciler_event(module_engine, action.id)
    assert (event.event_type, event.payload) == (
        "action.expired",
        {"request_id": str(action.id), "reason_code": "DISPATCH_ABANDONED"},
    )
    _assert_valid_chain(module_engine, tenant.slug, action.id, ActionState.EXPIRED, capsys)

    # A late T3 issues no grant.
    late = EngineGrantStore(gateway_engine).issue(tenant.tenant_id, action.id)
    assert isinstance(late, GrantRefused) and late.state is ActionState.EXPIRED
    grants = _scalar(
        module_engine,
        "SELECT count(*) FROM execution_grants WHERE action_request_id = :r",
        r=action.id,
    )
    assert grants == 0
    assert _refund_count(module_engine, tenant.tenant_id) == 0


# --- 5. overdue PENDING approval ----------------------------------------------------------


def _reviewer_key(admin: Engine, reviewer: Principal) -> str:
    with admin.begin() as connection:
        return issue_key(
            connection, reviewer.tenant_slug, PrincipalType.REVIEWER, reviewer.name
        ).key.value


def _listed(client: TestClient, key: str, status: str) -> set[str]:
    response = client.get(
        f"/v1/approvals?status={status}&limit=100", headers={"Authorization": f"Bearer {key}"}
    )
    assert response.status_code == 200, response.content
    return {item["id"] for item in response.json()["items"]}


def test_an_overdue_pending_approval_is_expired_and_can_no_longer_be_approved(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: TestClient,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = _pending_approval(gateway_engine, tenant)

    # Deadline not reached: nothing to do (also with a zero grace).
    assert _reconcile(module_engine, tenant.slug, capsys, *GRACE_0) == (0, [], _summary(), "")

    approval_id = _expire_approval(module_engine, action.id)
    code, outcomes, summary, _ = _reconcile(module_engine, tenant.slug, capsys, *GRACE_60)

    # No grace for approval deadlines: resolved even with a 60 s grace.
    assert code == 0
    assert outcomes == [
        _resolved(action.id, tenant.slug, ActionState.PENDING_APPROVAL, "APPROVAL_DEADLINE_PASSED")
    ]
    assert summary == _summary(resolved=1)
    assert _state(module_engine, action.id) is ActionState.EXPIRED
    with module_engine.connect() as connection:
        approval = connection.execute(
            text("SELECT status, reviewer_id, decided_at FROM approvals WHERE id = :id"),
            {"id": approval_id},
        ).one()
    assert (approval.status, approval.reviewer_id, approval.decided_at) == ("EXPIRED", None, None)
    event = _reconciler_event(module_engine, action.id)
    assert (event.event_type, event.payload) == (
        "action.approval_expired",
        {
            "request_id": str(action.id),
            "approval_id": str(approval_id),
            "reason_code": "APPROVAL_DEADLINE_PASSED",
        },
    )
    assert [e.event_type for e in _events(module_engine, action.id)] == [
        "action.requested",
        "action.approval_requested",
        "action.approval_expired",
    ]
    _assert_valid_chain(module_engine, tenant.slug, action.id, ActionState.EXPIRED, capsys)

    key = _reviewer_key(module_engine, reviewer)
    response = api.post(
        f"/v1/approvals/{approval_id}/approve", headers={"Authorization": f"Bearer {key}"}
    )
    assert response.status_code == 409
    body = response.json()
    assert (body["code"], body["approval_status"], body["state"]) == (
        "APPROVAL_NOT_PENDING",
        "EXPIRED",
        "EXPIRED",
    )
    assert str(approval_id) not in _listed(api, key, "PENDING")
    assert str(approval_id) in _listed(api, key, "EXPIRED")
    assert _refund_count(module_engine, tenant.tenant_id) == 0
    _assert_valid_chain(module_engine, tenant.slug, action.id, ActionState.EXPIRED, capsys)


# --- 6. races with T4 ---------------------------------------------------------------------


def _waiting_on_locks(admin: Engine) -> int:
    count: int = _scalar(
        admin,
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE datname = current_database() AND wait_event_type = 'Lock'",
    )
    return count


def _reconcile_in_thread(admin: Engine, slug: str) -> tuple[RunSummary | None, list[Any]]:
    outcomes: list[ReconcileOutcome] = []
    summary = run_reconciliation(
        admin,
        tenant_slug=slug,
        limit=100,
        grace=datetime.timedelta(0),
        dry_run=False,
        emit=outcomes.append,
    )
    return summary, list(outcomes)


def _t4_in_thread(executor_engine: Engine, grant_id: uuid.UUID) -> ExecutionOutcome | DBAPIError:
    try:
        return _t4(executor_engine, grant_id)
    except DBAPIError as error:  # lock timeout while the test held the row
        return error


@pytest.mark.parametrize("stuck", [ActionState.EXECUTING, ActionState.UNKNOWN])
def test_the_reconciler_and_t4_racing_change_the_request_exactly_once(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    stuck: ActionState,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if stuck is ActionState.EXECUTING:
        action, grant_id = _executing(gateway_engine, tenant)
    else:
        action, grant_id = _unknown(gateway_engine, executor_engine, tenant)
    _expire_grant(module_engine, grant_id)

    with module_engine.connect() as holder, ThreadPoolExecutor(max_workers=2) as pool:
        transaction = holder.begin()
        holder.execute(
            text("SELECT id FROM action_requests WHERE id = :id FOR UPDATE"), {"id": action.id}
        )
        reconciling = pool.submit(_reconcile_in_thread, module_engine, tenant.slug)
        executing = pool.submit(_t4_in_thread, executor_engine, grant_id)
        deadline = time.monotonic() + 3.0  # both lock_timeouts are 5 s
        while _waiting_on_locks(module_engine) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)  # polling for a condition, not timing the race
        transaction.rollback()  # release: both race for the request row
        summary, outcomes = reconciling.result(timeout=30)
        t4 = executing.result(timeout=30)

    assert summary is not None and summary.anomalies == 0
    reconciler_resolved = summary.resolved == 1
    t4_concluded = isinstance(t4, ExecutionOutcome) and t4.decided
    assert reconciler_resolved != t4_concluded  # exactly one of them changed the state

    if reconciler_resolved:
        # T4 then found the grant EXPIRED (refused) or timed out waiting for the lock.
        if isinstance(t4, ExecutionOutcome):
            assert (t4.decided, t4.reason_code) == (False, ReasonCode.GRANT_NOT_USABLE)
        else:
            assert getattr(t4.orig, "sqlstate", None) == LOCK_NOT_AVAILABLE
    else:
        assert isinstance(t4, ExecutionOutcome)
        assert (t4.state, t4.reason_code) == (ActionState.EXPIRED, ReasonCode.GRANT_EXPIRED)
        # The reconciler saw the new state under the lock, timed out, or selected nothing.
        assert all(
            (o.result.value, o.reason_code) in {("skipped", "RACED"), ("skipped", "LOCKED")}
            for o in outcomes
        )

    assert _state(module_engine, action.id) is ActionState.EXPIRED
    assert _grant_status(module_engine, grant_id) == "EXPIRED"
    assert _refund_count(module_engine, tenant.tenant_id) == 0
    expired = [e for e in _events(module_engine, action.id) if e.event_type == "action.expired"]
    assert len(expired) == 1
    assert expired[0].actor_id == ("reconciler" if reconciler_resolved else "executor")
    _assert_valid_chain(module_engine, tenant.slug, action.id, ActionState.EXPIRED, capsys)


# --- 7. anomaly ---------------------------------------------------------------------------


def test_a_refund_for_an_unknown_request_is_an_anomaly_that_changes_nothing(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action, grant_id = _unknown(gateway_engine, executor_engine, tenant)
    # Planted by the owner; refunds have no guard trigger, so nothing is disabled.
    _as_admin(
        module_engine,
        "INSERT INTO refunds (tenant_id, order_id, amount_minor, currency, action_request_id) "
        "VALUES (:t, :o, :amount, 'EUR', :r)",
        t=tenant.tenant_id,
        o=tenant.order_id,
        amount=ALLOW_AMOUNT,
        r=action.id,
    )
    events_before = _audit_count(module_engine)

    code, outcomes, summary, err = _reconcile(module_engine, tenant.slug, capsys, *GRACE_0)

    assert (code, err) == (reconcile_cli.EXIT_ANOMALIES, "")
    assert outcomes == [
        {
            "request_id": str(action.id),
            "tenant": tenant.slug,
            "from_state": "UNKNOWN",
            "to_state": None,
            "result": "anomaly",
            "reason_code": "REFUND_WITHOUT_SUCCESS",
        }
    ]
    assert summary == _summary(anomalies=1)
    assert _state(module_engine, action.id) is ActionState.UNKNOWN
    assert _grant_status(module_engine, grant_id) == "ISSUED"
    assert _audit_count(module_engine) == events_before


# --- 8. dry run ---------------------------------------------------------------------------


def _all_kinds(
    admin: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> dict[str, StoredAction]:
    """One reconcilable request of each kind, plus requests that must stay as they are."""
    unknown, unknown_grant = _unknown(gateway_engine, executor_engine, tenant)
    _expire_grant(admin, unknown_grant, seconds_ago=120)  # past a 60 s grace too
    executing, executing_grant = _executing(gateway_engine, tenant)
    _expire_grant(admin, executing_grant, seconds_ago=120)
    authorized = _authorized(gateway_engine, tenant)
    _age_request(admin, authorized.id)
    # TASK-017: the allow-band refund before the 6 000 ones (after them its cumulative
    # amount on the order, 10 000, would need approval).
    succeeded = _succeeded_with_lost_response(gateway_engine, executor_engine, tenant)
    pending = _pending_approval(gateway_engine, tenant)
    _expire_approval(admin, pending.id)
    denied: StoredAction = _submit(gateway_engine, tenant.agent, tenant.order_id, DENY_AMOUNT)
    fresh_pending = _pending_approval(gateway_engine, tenant)  # deadline not reached
    return {
        "unknown": unknown,
        "executing": executing,
        "authorized": authorized,
        "pending": pending,
        "succeeded": succeeded,
        "denied": denied,
        "fresh_pending": fresh_pending,
    }


def _tenant_rows(admin: Engine, tenant_id: uuid.UUID) -> dict[str, Any]:
    with admin.connect() as connection:

        def rows(sql: str) -> list[tuple[Any, ...]]:
            result = connection.execute(text(sql), {"t": tenant_id}).all()
            return sorted(tuple(row) for row in result)

        return {
            "requests": rows(
                "SELECT id, state, updated_at FROM action_requests WHERE tenant_id = :t"
            ),
            "grants": rows("SELECT id, status FROM execution_grants WHERE tenant_id = :t"),
            "approvals": rows("SELECT id, status FROM approvals WHERE tenant_id = :t"),
            "refunds": rows("SELECT id FROM refunds WHERE tenant_id = :t"),
            "events": rows("SELECT count(*) FROM audit_events WHERE CAST(:t AS uuid) IS NOT NULL"),
        }


def test_a_dry_run_decides_but_writes_nothing(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    requests = _all_kinds(module_engine, gateway_engine, executor_engine, tenant)
    before = _tenant_rows(module_engine, tenant.tenant_id)

    code, outcomes, summary, _ = _reconcile(
        module_engine, tenant.slug, capsys, *GRACE_60, "--dry-run"
    )

    assert code == 0
    assert summary == _summary(resolved=4, dry=True)
    assert {(o["request_id"], o["from_state"], o["reason_code"]) for o in outcomes} == {
        (str(requests["unknown"].id), "UNKNOWN", "RECONCILED_NO_EFFECT"),
        (str(requests["executing"].id), "EXECUTING", "RECONCILED_NO_EFFECT"),
        (str(requests["authorized"].id), "AUTHORIZED", "DISPATCH_ABANDONED"),
        (str(requests["pending"].id), "PENDING_APPROVAL", "APPROVAL_DEADLINE_PASSED"),
    }
    assert _tenant_rows(module_engine, tenant.tenant_id) == before

    # The real run does what the dry run announced.
    code, real, summary, _ = _reconcile(module_engine, tenant.slug, capsys, *GRACE_60)
    assert (code, summary) == (0, _summary(resolved=4))
    assert sorted(real, key=lambda o: o["request_id"]) == sorted(
        outcomes, key=lambda o: o["request_id"]
    )


# --- 9. tenant filter ---------------------------------------------------------------------


def _seed_agent(slug: str) -> tuple[Principal, uuid.UUID]:
    tenant_id = seed_id(f"{slug}/tenant")
    agent = Principal(
        tenant_id, slug, PrincipalType.AGENT, seed_id(f"{slug}/agent/support-bot"), "support-bot"
    )
    return agent, seed_id(f"{slug}/order-1")


def test_the_tenant_filter_never_touches_another_tenant(
    module_engine: Engine, gateway_engine: Engine, capsys: pytest.CaptureFixture[str]
) -> None:
    acme_agent, acme_order = _seed_agent("acme")
    globex_agent, globex_order = _seed_agent("globex")
    acme = _submit(gateway_engine, acme_agent, acme_order, ALLOW_AMOUNT)
    globex = _submit(gateway_engine, globex_agent, globex_order, ALLOW_AMOUNT)
    assert acme.state is globex.state is ActionState.AUTHORIZED
    _age_request(module_engine, acme.id)
    _age_request(module_engine, globex.id)

    code, outcomes, summary, _ = _reconcile(module_engine, "acme", capsys, *GRACE_60)

    assert code == 0
    assert {o["tenant"] for o in outcomes} == {"acme"}
    assert str(acme.id) in {o["request_id"] for o in outcomes}
    assert str(globex.id) not in {o["request_id"] for o in outcomes}
    assert _state(module_engine, acme.id) is ActionState.EXPIRED
    assert _state(module_engine, globex.id) is ActionState.AUTHORIZED
    assert all(e.actor_id != "reconciler" for e in _events(module_engine, globex.id))
    assert summary == _summary(resolved=1)

    # An unknown tenant: exit 2, a fixed message, nothing printed or changed.
    marker = f"no-such-{uuid.uuid4().hex[:8]}"
    assert _reconcile(module_engine, marker, capsys, *GRACE_60) == (
        2,
        [],
        None,
        reconcile_cli.UNKNOWN_TENANT_MESSAGE + "\n",
    )
    assert _state(module_engine, globex.id) is ActionState.AUTHORIZED


# --- 10. least privilege ------------------------------------------------------------------


def test_a_reconciler_transaction_runs_as_the_gateway_role(module_engine: Engine) -> None:
    with reconciler_transaction(module_engine) as connection:
        assert connection.execute(text("SELECT current_user")).scalar_one() == (
            "agentguard_gateway"
        )
        assert connection.execute(text("SHOW lock_timeout")).scalar_one() == "5s"
    # SET LOCAL ends with the transaction: the pooled connection is the owner again.
    with module_engine.connect() as connection:
        assert connection.execute(text("SELECT current_user")).scalar_one() != (
            "agentguard_gateway"
        )


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE orders SET refunded_minor = refunded_minor + 1 WHERE id = :order_id",
        "INSERT INTO refunds (tenant_id, order_id, amount_minor, currency, action_request_id) "
        "VALUES (:tenant_id, :order_id, 1, 'EUR', :request_id)",
        "UPDATE policy_versions SET status = 'revoked' WHERE id = :policy_id",
        "UPDATE api_credentials SET revoked_at = clock_timestamp()",
        "DELETE FROM audit_events",
    ],
    ids=["update-orders", "insert-refunds", "revoke-policy", "revoke-keys", "delete-audit"],
)
def test_a_reconciler_transaction_cannot_cause_effects(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant, sql: str
) -> None:
    action = _authorized(gateway_engine, tenant)
    values = {
        "tenant_id": tenant.tenant_id,
        "order_id": tenant.order_id,
        "request_id": action.id,
        "policy_id": tenant.policy_id,
    }
    params = {name: value for name, value in values.items() if f":{name}" in sql}
    with reconciler_transaction(module_engine) as connection:
        expect_sqlstate(connection, sql, params, INSUFFICIENT_PRIVILEGE)


# --- 11. idempotence ----------------------------------------------------------------------


def test_running_twice_resolves_nothing_the_second_time(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    requests = _all_kinds(module_engine, gateway_engine, executor_engine, tenant)

    first = _reconcile(module_engine, tenant.slug, capsys, *GRACE_0)
    assert (first[0], first[2]) == (0, _summary(resolved=4))
    events_after_first = _audit_count(module_engine)

    second = _reconcile(module_engine, tenant.slug, capsys, *GRACE_0)
    assert second == (0, [], _summary(), "")
    assert _audit_count(module_engine) == events_after_first

    expected = {
        "unknown": ActionState.EXPIRED,
        "executing": ActionState.EXPIRED,
        "authorized": ActionState.EXPIRED,
        "pending": ActionState.EXPIRED,
        "succeeded": ActionState.SUCCEEDED,
        "denied": ActionState.DENIED,
        "fresh_pending": ActionState.PENDING_APPROVAL,
    }
    for name, state in expected.items():
        request_id = requests[name].id
        assert _state(module_engine, request_id) is state, name
        _assert_valid_chain(module_engine, tenant.slug, request_id, state, capsys)
    assert _refund_count(module_engine, tenant.tenant_id) == 1  # the succeeded one only


# --- 12. final sweep (keep last) ----------------------------------------------------------


def _touched(connection: Connection) -> list[Any]:
    return list(
        connection.execute(
            text(
                "SELECT t.slug, e.payload->>'request_id' AS request_id, count(*) AS events "
                "FROM audit_events e JOIN tenants t ON t.id = e.tenant_id "
                "WHERE e.actor_type = 'service' AND e.actor_id = 'reconciler' "
                "GROUP BY t.slug, e.payload->>'request_id'"
            )
        ).all()
    )


def test_every_request_the_reconciler_touched_has_a_valid_chain(module_engine: Engine) -> None:
    with module_engine.connect() as connection:
        touched = _touched(connection)
        assert len(touched) >= 10  # the scenarios above resolved at least this many
        for row in touched:
            assert row.events == 1  # one resolution, one event, never again
            trace = audit_cli.trace_request(connection, row.slug, uuid.UUID(row.request_id))
            assert trace is not None and trace.verdict is not None
            assert trace.verdict.violations == (), row.request_id
            assert trace.verdict.current_state is ActionState.EXPIRED
