"""Shared helpers for the revocation integration tests (TASK-012).

The code under test runs as the real logins: T1-T3 as `gateway_app`, T4 as
`executor_app` (in-process), the revocation and the reconciler with the admin engine,
exactly as the operator runs them (each of their transactions drops to its role). The
superuser otherwise only sets up isolated tenants, observes, and tampers with deadlines
(the guard trigger disabled only inside that one committed admin transaction).

Pause points need AGENTGUARD_ENV=test and AGENTGUARD_TEST_HOOKS=1 in this process only:
`enable_pause_points` sets both with monkeypatch (the compose `tests` service is not
changed) and uninstalls every callback afterwards.
"""

import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from agentguard.api.dispatch import Dispatcher
from agentguard.auth.principal import Principal
from agentguard.cli import audit as audit_cli
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import Verdict
from agentguard.domain.revocation import RevocationReason
from agentguard.executor.client import UnavailableCode
from agentguard.executor.service import EngineExecutionStore, ExecutionOutcome
from agentguard.persistence.actions import StoredAction, submit_action
from agentguard.persistence.approvals import EngineApprovalStore, ReviewOutcome
from agentguard.persistence.grants import EngineGrantStore, GrantIssued
from agentguard.persistence.revocation import (
    ActionRevocation,
    PolicyRevocation,
    revoke_action,
    revoke_policy,
)
from agentguard.testing import hooks
from tests.integration.services import InProcessExecutor, Tenant, refund_call

ALLOW_AMOUNT = 1_000  # demo policy: <= 5000 allow
APPROVAL_AMOUNT = 6_000  # 5001-20000 require_approval
DENY_AMOUNT = 30_000  # above 20000 deny
OPERATOR = "ops.alice"
REASON = RevocationReason.SECURITY_INCIDENT

LOCK_NOT_AVAILABLE = "55P03"
DEADLOCK_DETECTED = "40P01"

_DISABLE_GRANT_GUARD = "ALTER TABLE execution_grants DISABLE TRIGGER trg_execution_grants_guard"
_ENABLE_GRANT_GUARD = "ALTER TABLE execution_grants ENABLE TRIGGER trg_execution_grants_guard"
_DISABLE_APPROVAL_GUARD = "ALTER TABLE approvals DISABLE TRIGGER trg_approvals_guard"
_ENABLE_APPROVAL_GUARD = "ALTER TABLE approvals ENABLE TRIGGER trg_approvals_guard"


def enable_pause_points(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Body of an autouse fixture: test env + hooks for this test only."""
    monkeypatch.setenv("AGENTGUARD_ENV", "test")
    monkeypatch.setenv("AGENTGUARD_TEST_HOOKS", "1")
    try:
        yield
    finally:
        hooks.uninstall()


# --- the code under test ------------------------------------------------------------------


def submit(gateway: Engine, principal: Principal, order_id: uuid.UUID, amount: int) -> StoredAction:
    """T1 as gateway_app; returns the committed request."""
    with gateway.begin() as connection:
        result = submit_action(
            connection,
            principal,
            refund_call(order_id, amount),
            f"it-{uuid.uuid4().hex}",
            uuid.uuid4(),
        )
    return result.action


def authorized(gateway: Engine, tenant: Tenant) -> StoredAction:
    action = submit(gateway, tenant.agent, tenant.order_id, ALLOW_AMOUNT)
    assert action.state is ActionState.AUTHORIZED
    return action


def pending_approval(gateway: Engine, tenant: Tenant) -> StoredAction:
    action = submit(gateway, tenant.agent, tenant.order_id, APPROVAL_AMOUNT)
    assert action.state is ActionState.PENDING_APPROVAL
    return action


def issue(gateway: Engine, tenant: Tenant, action: StoredAction) -> uuid.UUID:
    """T3: EXECUTING with an ISSUED grant; the executor is never called."""
    issued = EngineGrantStore(gateway).issue(tenant.tenant_id, action.id)
    assert isinstance(issued, GrantIssued), issued
    return issued.grant_id


def executing(gateway: Engine, tenant: Tenant) -> tuple[StoredAction, uuid.UUID]:
    action = authorized(gateway, tenant)
    return action, issue(gateway, tenant, action)


def approve(gateway: Engine, reviewer: Principal, approval_id: uuid.UUID) -> ReviewOutcome | None:
    """T2 approve as gateway_app (no dispatch)."""
    return EngineApprovalStore(gateway).review(reviewer, approval_id, Verdict.APPROVE, uuid.uuid4())


def reject(gateway: Engine, reviewer: Principal, approval_id: uuid.UUID) -> ReviewOutcome | None:
    return EngineApprovalStore(gateway).review(reviewer, approval_id, Verdict.REJECT, uuid.uuid4())


def unknown(gateway: Engine, executor: Engine, tenant: Tenant) -> tuple[StoredAction, uuid.UUID]:
    """T1 + T3, then the executor times out before T4: UNKNOWN, grant ISSUED."""
    client = InProcessExecutor(executor)
    client.fail_before = UnavailableCode.TIMEOUT
    action = authorized(gateway, tenant)
    result = Dispatcher(EngineGrantStore(gateway), client).dispatch(tenant.tenant_id, action)
    assert result.state is ActionState.UNKNOWN
    [grant_id] = client.calls
    return action, grant_id


def succeeded(gateway: Engine, executor: Engine, tenant: Tenant) -> StoredAction:
    client = InProcessExecutor(executor)
    action = authorized(gateway, tenant)
    result = Dispatcher(EngineGrantStore(gateway), client).dispatch(tenant.tenant_id, action)
    assert result.state is ActionState.SUCCEEDED
    return action


def t4(executor: Engine, grant_id: uuid.UUID) -> ExecutionOutcome:
    return EngineExecutionStore(executor).execute(grant_id)


def t4_or_error(executor: Engine, grant_id: uuid.UUID) -> ExecutionOutcome | DBAPIError:
    try:
        return t4(executor, grant_id)
    except DBAPIError as error:
        return error


def revoke_policy_now(admin: Engine, tenant: Tenant, *, dry_run: bool = False) -> Any:
    result: PolicyRevocation | None = revoke_policy(
        admin,
        tenant_slug=tenant.slug,
        policy_version_id=tenant.policy_id,
        reason=REASON,
        operator=OPERATOR,
        dry_run=dry_run,
    )
    assert result is not None
    return result


def revoke_action_now(admin: Engine, tenant: Tenant, request_id: uuid.UUID) -> Any:
    result: ActionRevocation | None = revoke_action(
        admin,
        tenant_slug=tenant.slug,
        request_id=request_id,
        reason=REASON,
        operator=OPERATOR,
        dry_run=False,
    )
    assert result is not None
    return result


# --- the superuser: observation and tampering ---------------------------------------------


def as_admin(admin: Engine, *statements: str, **params: Any) -> None:
    with admin.begin() as connection:
        for statement in statements:
            connection.execute(text(statement), params)


def scalar(engine: Engine, sql: str, **params: Any) -> Any:
    with engine.connect() as connection:
        return connection.execute(text(sql), params).scalar_one()


def state(admin: Engine, request_id: uuid.UUID) -> ActionState:
    return ActionState(
        scalar(admin, "SELECT state FROM action_requests WHERE id = :id", id=request_id)
    )


def grant_status(admin: Engine, grant_id: uuid.UUID) -> str:
    status: str = scalar(admin, "SELECT status FROM execution_grants WHERE id = :id", id=grant_id)
    return status


def approval_of(admin: Engine, request_id: uuid.UUID) -> tuple[uuid.UUID, str]:
    with admin.connect() as connection:
        row = connection.execute(
            text("SELECT id, status FROM approvals WHERE action_request_id = :r"), {"r": request_id}
        ).one()
    return row.id, str(row.status)


def grant_count(admin: Engine, request_id: uuid.UUID) -> int:
    count: int = scalar(
        admin, "SELECT count(*) FROM execution_grants WHERE action_request_id = :r", r=request_id
    )
    return count


def refund_count(admin: Engine, tenant_id: uuid.UUID) -> int:
    count: int = scalar(admin, "SELECT count(*) FROM refunds WHERE tenant_id = :t", t=tenant_id)
    return count


def policy_status(admin: Engine, tenant: Tenant) -> str:
    status: str = scalar(
        admin, "SELECT status FROM policy_versions WHERE id = :id", id=tenant.policy_id
    )
    return status


def events(admin: Engine, request_id: uuid.UUID) -> list[Any]:
    with admin.connect() as connection:
        return list(
            connection.execute(
                text(
                    "SELECT event_type, actor_type, actor_id, correlation_id, payload "
                    "FROM audit_events WHERE payload->>'request_id' = :r ORDER BY id"
                ),
                {"r": str(request_id)},
            ).all()
        )


def policy_events(admin: Engine, tenant: Tenant) -> list[Any]:
    with admin.connect() as connection:
        return list(
            connection.execute(
                text(
                    "SELECT event_type, actor_type, actor_id, correlation_id, payload "
                    "FROM audit_events WHERE tenant_id = :t AND event_type = 'policy.revoked' "
                    "ORDER BY id"
                ),
                {"t": tenant.tenant_id},
            ).all()
        )


def audit_count(admin: Engine) -> int:
    count: int = scalar(admin, "SELECT count(*) FROM audit_events")
    return count


def chain_violations(admin: Engine, tenant: Tenant, request_id: uuid.UUID) -> tuple[Any, ...]:
    with admin.connect() as connection:
        trace = audit_cli.trace_request(connection, tenant.slug, request_id)
    assert trace is not None and trace.verdict is not None
    return tuple(trace.verdict.violations)


def assert_valid_chain(
    admin: Engine, tenant: Tenant, request_id: uuid.UUID, expected: ActionState
) -> None:
    with admin.connect() as connection:
        trace = audit_cli.trace_request(connection, tenant.slug, request_id)
    assert trace is not None and trace.verdict is not None
    assert trace.verdict.current_state is expected
    assert trace.verdict.violations == ()


def open_requests_on_policy(admin: Engine, tenant: Tenant) -> int:
    """Requests on the tenant's (original) policy version that could still change and are
    revocable: anything but final states and UNKNOWN."""
    count: int = scalar(
        admin,
        "SELECT count(*) FROM action_requests WHERE policy_version_id = :p "
        "AND state IN ('RECEIVED', 'PENDING_APPROVAL', 'AUTHORIZED', 'EXECUTING')",
        p=tenant.policy_id,
    )
    return count


def move_grant_expiry(admin: Engine, grant_id: uuid.UUID, seconds_from_now: float) -> None:
    """Set the grant's `expires_at` to `clock_timestamp() + seconds` (may be negative)."""
    as_admin(
        admin,
        _DISABLE_GRANT_GUARD,
        "UPDATE execution_grants SET "
        "issued_at = least(issued_at, clock_timestamp() + make_interval(secs => :s) "
        "- interval '30 seconds'), "
        "expires_at = clock_timestamp() + make_interval(secs => :s) WHERE id = :id",
        _ENABLE_GRANT_GUARD,
        id=grant_id,
        s=seconds_from_now,
    )


def move_approval_deadline_into_the_past(admin: Engine, request_id: uuid.UUID) -> None:
    as_admin(
        admin,
        _DISABLE_APPROVAL_GUARD,
        "UPDATE approvals SET created_at = clock_timestamp() - interval '10 minutes', "
        "expires_at = clock_timestamp() - interval '1 second' WHERE action_request_id = :r",
        _ENABLE_APPROVAL_GUARD,
        r=request_id,
    )


# --- waiting for a condition (never for the race itself) ----------------------------------


def eventually(predicate: Callable[[], bool], timeout: float = 5.0) -> None:
    """Poll `predicate` until true; fail fast after `timeout` seconds."""
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            pytest.fail("condition not reached in time")
        time.sleep(0.02)  # polling a condition, not timing the race


def lock_waiters(admin: Engine, wait_event: str | None = None) -> int:
    """Backends of this database waiting on a heavyweight lock (`advisory`, `tuple`,
    `transactionid`, …); every wait_event when `wait_event` is None."""
    count: int = scalar(
        admin,
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
        "AND wait_event_type = 'Lock' "
        "AND (CAST(:e AS text) IS NULL OR wait_event = CAST(:e AS text))",
        e=wait_event,
    )
    return count


def wait_for_advisory_waiters(admin: Engine, n: int = 1) -> None:
    eventually(lambda: lock_waiters(admin, "advisory") >= n)


def wait_for_row_lock_waiters(admin: Engine, n: int = 1) -> None:
    eventually(lambda: lock_waiters(admin) >= n)
