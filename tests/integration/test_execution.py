"""Integration: execution grants, the executor transaction and per-service logins (TASK-008).

Every engine of the code under test connects as a real login created by
`bootstrap_logins`: T1 and T3 as `gateway_app`, T4 as `executor_app`. The superuser
(`module_engine`) only sets up isolated tenants, tampers with rows on purpose and reads
results. Each test gets its own tenant (`make_tenant`), so committed refunds and policy
revocations never leak into other tests. The executor runs in-process; its HTTP route
is exercised with a TestClient against the same database.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import threading
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import DBAPIError

from agentguard.api.dispatch import Dispatcher
from agentguard.auth.principal import PrincipalType
from agentguard.cli.db import (
    CONSOLE_LOGIN,
    EXECUTOR_LOGIN,
    GATEWAY_LOGIN,
    LOCK_TIMEOUT,
    LOGINS,
    bootstrap_logins,
)
from agentguard.cli.keys import issue_key
from agentguard.config import Settings
from agentguard.domain.actions import ActionState
from agentguard.domain.execution import ReasonCode
from agentguard.executor.client import EXECUTIONS_PATH, UnavailableCode
from agentguard.executor.main import create_app as create_executor_app
from agentguard.executor.service import EngineExecutionStore, ExecutionOutcome, execute_grant
from agentguard.main import create_app
from agentguard.persistence.actions import StoredAction, submit_action
from agentguard.persistence.grants import EngineGrantStore, GrantIssued
from agentguard.persistence.locks import lock_policy_exclusive
from tests.integration.dbutil import (
    CHECK_VIOLATION,
    FOREIGN_KEY_VIOLATION,
    INSUFFICIENT_PRIVILEGE,
    UNIQUE_VIOLATION,
    downgrade,
    migrate,
)
from tests.integration.services import (
    InProcessExecutor,
    Tenant,
    login_url,
    make_tenant,
    refund_call,
    request_state,
)

pytestmark = pytest.mark.integration

TOKEN = "integration-executor-token-" + uuid.uuid4().hex


# --- fixtures and helpers -----------------------------------------------------------------


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine)


def _submit(gateway_engine: Engine, tenant: Tenant, amount: int) -> StoredAction:
    """T1 as gateway_app; returns the committed request."""
    with gateway_engine.begin() as connection:
        result = submit_action(
            connection,
            tenant.agent,
            refund_call(tenant.order_id, amount),
            f"it-{uuid.uuid4().hex}",
            uuid.uuid4(),
        )
    return result.action


def _issue(gateway_engine: Engine, tenant: Tenant, action: StoredAction) -> uuid.UUID:
    """T3 as gateway_app; the grant must be issued."""
    issued = EngineGrantStore(gateway_engine).issue(tenant.tenant_id, action.id)
    assert isinstance(issued, GrantIssued), issued
    return issued.grant_id


def _authorized_with_grant(
    gateway_engine: Engine, tenant: Tenant, amount: int = 1_000
) -> tuple[StoredAction, uuid.UUID]:
    action = _submit(gateway_engine, tenant, amount)
    assert action.state is ActionState.AUTHORIZED
    return action, _issue(gateway_engine, tenant, action)


def _t4(executor_engine: Engine, grant_id: uuid.UUID) -> ExecutionOutcome:
    return EngineExecutionStore(executor_engine).execute(grant_id)


def _one(engine: Engine, sql: str, **params: Any) -> Any:
    with engine.connect() as connection:
        return connection.execute(text(sql), params).one()


def _scalar(engine: Engine, sql: str, **params: Any) -> Any:
    with engine.connect() as connection:
        return connection.execute(text(sql), params).scalar_one()


def _state(engine: Engine, request_id: uuid.UUID) -> ActionState:
    with engine.connect() as connection:
        return request_state(connection, request_id)


def _grant(engine: Engine, grant_id: uuid.UUID) -> Any:
    return _one(engine, "SELECT * FROM execution_grants WHERE id = :id", id=grant_id)


def _refunds(engine: Engine, tenant: Tenant) -> list[Any]:
    with engine.connect() as connection:
        return list(
            connection.execute(
                text("SELECT * FROM refunds WHERE tenant_id = :t ORDER BY created_at"),
                {"t": tenant.tenant_id},
            ).all()
        )


def _refunded(engine: Engine, tenant: Tenant) -> int:
    value: int = _scalar(
        engine, "SELECT refunded_minor FROM orders WHERE id = :id", id=tenant.order_id
    )
    return value


def _events(engine: Engine, request_id: uuid.UUID) -> list[str]:
    with engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT event_type FROM audit_events WHERE payload->>'request_id' = :id ORDER BY id"
            ),
            {"id": str(request_id)},
        ).all()
    return [row.event_type for row in rows]


def _assert_no_effect(admin: Engine, tenant: Tenant) -> None:
    assert _refunds(admin, tenant) == []
    assert _refunded(admin, tenant) == 0


def _as_admin(admin: Engine, *statements: str, **params: Any) -> None:
    """Run statements in one committed superuser transaction (tampering, revocation)."""
    with admin.begin() as connection:
        for statement in statements:
            connection.execute(text(statement), params)


# --- end to end through the gateway API ---------------------------------------------------


@pytest.fixture
def api(gateway_engine: Engine, executor_engine: Engine) -> Iterator[tuple[TestClient, Any]]:
    executor = InProcessExecutor(executor_engine)
    settings = Settings(database_url=gateway_engine.url.render_as_string(hide_password=False))
    with TestClient(create_app(settings, executor_client=executor)) as client:
        yield client, executor


def _api_key(admin: Engine, tenant: Tenant) -> str:
    with admin.begin() as connection:
        return issue_key(connection, tenant.slug, PrincipalType.AGENT, "agent").key.value


def _post(client: TestClient, key: str, idempotency_key: str, amount: int, order: uuid.UUID) -> Any:
    return client.post(
        "/v1/actions",
        json={
            "tool": "refund.create",
            "version": 1,
            "arguments": {"order_id": str(order), "amount_minor": amount, "currency": "EUR"},
        },
        headers={"Authorization": f"Bearer {key}", "Idempotency-Key": idempotency_key},
    )


def test_allow_is_executed_once_with_a_complete_audit_chain(
    module_engine: Engine, tenant: Tenant, api: tuple[TestClient, InProcessExecutor]
) -> None:
    client, executor = api
    key = _api_key(module_engine, tenant)

    response = _post(client, key, "pay-1", 1_200, tenant.order_id)

    assert response.status_code == 201, response.content
    body = response.json()
    assert body["state"] == "SUCCEEDED"
    request_id = uuid.UUID(body["id"])
    [refund] = _refunds(module_engine, tenant)
    assert (refund.action_request_id, refund.amount_minor, refund.currency) == (
        request_id,
        1_200,
        "EUR",
    )
    assert _refunded(module_engine, tenant) == 1_200
    [grant_id] = executor.calls
    grant = _grant(module_engine, grant_id)
    assert (grant.status, grant.action_request_id) == ("CONSUMED", request_id)
    assert grant.issued_at <= grant.consumed_at < grant.expires_at
    with module_engine.connect() as connection:
        events = connection.execute(
            text(
                "SELECT event_type, actor_type, actor_id, correlation_id FROM audit_events "
                "WHERE payload->>'request_id' = :id ORDER BY id"
            ),
            {"id": body["id"]},
        ).all()
    assert [(e.event_type, e.actor_type, e.actor_id) for e in events] == [
        ("action.requested", "agent", str(tenant.agent.principal_id)),
        ("action.grant_issued", "service", "gateway"),
        ("action.executed", "service", "executor"),
    ]
    assert {e.correlation_id for e in events} == {uuid.UUID(body["correlation_id"])}

    # The replay returns the same response and executes nothing again.
    replay = _post(client, key, "pay-1", 1_200, tenant.order_id)

    assert replay.status_code == 200
    assert replay.json() == body
    assert executor.calls == [grant_id]
    assert len(_refunds(module_engine, tenant)) == 1
    assert len(_events(module_engine, request_id)) == 3


def test_require_approval_stays_pending_without_a_grant(
    module_engine: Engine, first_seed_counts: dict[str, int], api: tuple[TestClient, Any]
) -> None:
    client, executor = api
    big = make_tenant(module_engine, total_minor=12_000)
    key = _api_key(module_engine, big)

    response = _post(client, key, "big-1", 6_000, big.order_id)

    assert response.status_code == 201
    assert response.json()["state"] == "PENDING_APPROVAL"
    assert executor.calls == []
    count = _scalar(
        module_engine,
        "SELECT count(*) FROM execution_grants WHERE action_request_id = :id",
        id=uuid.UUID(response.json()["id"]),
    )
    assert count == 0


# --- single use and concurrency -----------------------------------------------------------


def test_second_call_with_the_same_grant_is_refused(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, grant_id = _authorized_with_grant(gateway_engine, tenant)

    first = _t4(executor_engine, grant_id)
    second = _t4(executor_engine, grant_id)

    assert (first.decided, first.state, first.reason_code) == (
        True,
        ActionState.SUCCEEDED,
        ReasonCode.EXECUTED,
    )
    assert (second.decided, second.reason_code) == (False, ReasonCode.GRANT_NOT_USABLE)
    assert len(_refunds(module_engine, tenant)) == 1
    assert _refunded(module_engine, tenant) == 1_000
    assert _events(module_engine, action.id)[-1] == "action.execution_refused"


def _race(engine_url: str, workers: int, work: Callable[[Any], ExecutionOutcome]) -> list[Any]:
    """Run `work(connection)` in `workers` threads, each in its own open transaction,
    released together by a barrier so the transactions really overlap."""
    engine = create_engine(engine_url, pool_size=workers, max_overflow=0)
    barrier = threading.Barrier(workers)

    def run(_: int) -> ExecutionOutcome:
        with engine.begin() as connection:
            barrier.wait(timeout=30)
            return work(connection)

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(run, range(workers)))
    finally:
        engine.dispose()


def test_twenty_concurrent_calls_with_one_grant_refund_exactly_once(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, grant_id = _authorized_with_grant(gateway_engine, tenant, 900)
    url = executor_engine.url.render_as_string(hide_password=False)

    outcomes = _race(url, 20, lambda connection: execute_grant(connection, grant_id))

    assert sum(o.decided for o in outcomes) == 1
    assert {o.reason_code for o in outcomes if not o.decided} == {ReasonCode.GRANT_NOT_USABLE}
    assert len(_refunds(module_engine, tenant)) == 1
    assert _refunded(module_engine, tenant) == 900
    assert _state(module_engine, action.id) is ActionState.SUCCEEDED
    assert _grant(module_engine, grant_id).status == "CONSUMED"


def test_concurrent_requests_never_exceed_the_refundable_balance(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    # Each 2000 is allowed (<= 5000) and fits alone; together they exceed the 3000 total.
    first, first_grant = _authorized_with_grant(gateway_engine, tenant, 2_000)
    second, second_grant = _authorized_with_grant(gateway_engine, tenant, 2_000)
    grants = iter([first_grant, second_grant])
    lock = threading.Lock()

    def work(connection: Any) -> ExecutionOutcome:
        with lock:
            grant_id = next(grants)
        return execute_grant(connection, grant_id)

    outcomes = _race(executor_engine.url.render_as_string(hide_password=False), 2, work)

    assert sorted((o.state, o.reason_code) for o in outcomes) == sorted(
        [
            (ActionState.SUCCEEDED, ReasonCode.EXECUTED),
            (ActionState.FAILED, ReasonCode.INSUFFICIENT_REFUNDABLE_BALANCE),
        ]
    )
    refunds = _refunds(module_engine, tenant)
    assert sum(r.amount_minor for r in refunds) == 2_000 <= tenant.total_minor
    assert _refunded(module_engine, tenant) == 2_000
    loser = next(o for o in outcomes if o.state is ActionState.FAILED)
    assert _grant(module_engine, loser.grant_id).status == "EXPIRED"
    assert {_state(module_engine, a.id) for a in (first, second)} == {
        ActionState.SUCCEEDED,
        ActionState.FAILED,
    }


# --- re-validation inside T4 --------------------------------------------------------------


_DISABLE_GRANT_GUARD = "ALTER TABLE execution_grants DISABLE TRIGGER trg_execution_grants_guard"
_ENABLE_GRANT_GUARD = "ALTER TABLE execution_grants ENABLE TRIGGER trg_execution_grants_guard"


def test_expired_grant_expires_the_request_without_effect(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, grant_id = _authorized_with_grant(gateway_engine, tenant)
    # The guard forbids changing timestamps, also for the owner; the test disables it
    # only inside its own committed transaction.
    _as_admin(
        module_engine,
        _DISABLE_GRANT_GUARD,
        "UPDATE execution_grants SET issued_at = clock_timestamp() - interval '2 minutes', "
        "expires_at = clock_timestamp() - interval '1 minute' WHERE id = :id",
        _ENABLE_GRANT_GUARD,
        id=grant_id,
    )

    outcome = _t4(executor_engine, grant_id)

    assert (outcome.state, outcome.reason_code) == (ActionState.EXPIRED, ReasonCode.GRANT_EXPIRED)
    assert _state(module_engine, action.id) is ActionState.EXPIRED  # EXECUTING -> EXPIRED
    assert _grant(module_engine, grant_id).status == "EXPIRED"
    assert _events(module_engine, action.id)[-1] == "action.expired"
    _assert_no_effect(module_engine, tenant)


def _revoke_policy(admin: Engine, tenant: Tenant) -> None:
    with admin.begin() as connection:
        lock_policy_exclusive(connection, tenant.policy_id)  # the revocation code path
        connection.execute(
            text(
                "UPDATE policy_versions SET status = 'revoked', revoked_at = clock_timestamp() "
                "WHERE id = :id"
            ),
            {"id": tenant.policy_id},
        )


def test_policy_revoked_between_t3_and_t4_revokes_without_effect(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, grant_id = _authorized_with_grant(gateway_engine, tenant)
    _revoke_policy(module_engine, tenant)

    outcome = _t4(executor_engine, grant_id)

    assert (outcome.state, outcome.reason_code) == (
        ActionState.REVOKED,
        ReasonCode.POLICY_NOT_PUBLISHED,
    )
    assert _grant(module_engine, grant_id).status == "EXPIRED"
    assert _events(module_engine, action.id)[-1] == "action.revoked"
    _assert_no_effect(module_engine, tenant)


def test_policy_revoked_before_t3_issues_no_grant(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant
) -> None:
    action = _submit(gateway_engine, tenant, 1_000)
    _revoke_policy(module_engine, tenant)

    issued = EngineGrantStore(gateway_engine).issue(tenant.tenant_id, action.id)

    assert not isinstance(issued, GrantIssued)
    assert issued.state is ActionState.REVOKED
    assert _state(module_engine, action.id) is ActionState.REVOKED
    count = _scalar(
        module_engine,
        "SELECT count(*) FROM execution_grants WHERE action_request_id = :id",
        id=action.id,
    )
    assert count == 0


def test_t3_issues_at_most_one_grant(
    gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, _grant_id = _authorized_with_grant(gateway_engine, tenant)

    again = EngineGrantStore(gateway_engine).issue(tenant.tenant_id, action.id)

    assert not isinstance(again, GrantIssued)
    assert again.state is ActionState.EXECUTING


_DISABLE_REQUEST_GUARD = "ALTER TABLE action_requests DISABLE TRIGGER trg_action_requests_guard"
_ENABLE_REQUEST_GUARD = "ALTER TABLE action_requests ENABLE TRIGGER trg_action_requests_guard"


@pytest.mark.parametrize(
    "tamper",
    [
        (
            _DISABLE_REQUEST_GUARD,
            "UPDATE action_requests SET args_canonical = :tampered_args WHERE id = :request_id",
            _ENABLE_REQUEST_GUARD,
        ),
        (
            _DISABLE_GRANT_GUARD,
            "UPDATE execution_grants SET fingerprint = repeat('a', 64) WHERE id = :grant_id",
            _ENABLE_GRANT_GUARD,
        ),
    ],
    ids=["args_canonical", "grant-fingerprint"],
)
def test_tampering_fails_closed_with_an_integrity_event(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    tamper: tuple[str, ...],
) -> None:
    action, grant_id = _authorized_with_grant(gateway_engine, tenant)
    # Same shape and canonical form as the original, only the amount differs.
    tampered_args = f'{{"amount_minor":2999,"currency":"EUR","order_id":"{tenant.order_id}"}}'
    _as_admin(
        module_engine,
        *tamper,
        request_id=action.id,
        grant_id=grant_id,
        tampered_args=tampered_args,
    )

    outcome = _t4(executor_engine, grant_id)

    assert (outcome.state, outcome.reason_code) == (ActionState.FAILED, ReasonCode.INTEGRITY_ERROR)
    assert _events(module_engine, action.id)[-1] == "action.integrity_error"
    assert _grant(module_engine, grant_id).status == "EXPIRED"
    _assert_no_effect(module_engine, tenant)


# --- lost responses -----------------------------------------------------------------------


def _dispatcher(gateway_engine: Engine, executor: InProcessExecutor) -> Dispatcher:
    return Dispatcher(EngineGrantStore(gateway_engine), executor)


def test_timeout_before_t4_is_unknown_and_a_late_call_changes_nothing(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    executor = InProcessExecutor(executor_engine)
    executor.fail_before = UnavailableCode.TIMEOUT
    action = _submit(gateway_engine, tenant, 1_000)

    result = _dispatcher(gateway_engine, executor).dispatch(tenant.tenant_id, action)

    assert result.state is ActionState.UNKNOWN
    assert _state(module_engine, action.id) is ActionState.UNKNOWN
    assert _events(module_engine, action.id)[-1] == "action.outcome_unknown"
    _assert_no_effect(module_engine, tenant)

    # The original call arriving late is refused: T4 only runs for EXECUTING requests.
    [grant_id] = executor.calls
    late = _t4(executor_engine, grant_id)

    assert (late.decided, late.reason_code) == (False, ReasonCode.REQUEST_NOT_EXECUTING)
    assert _state(module_engine, action.id) is ActionState.UNKNOWN
    assert _grant(module_engine, grant_id).status == "ISSUED"  # left to reconciliation
    _assert_no_effect(module_engine, tenant)


def test_lost_response_after_commit_keeps_succeeded(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    executor = InProcessExecutor(executor_engine)
    executor.fail_after = UnavailableCode.TIMEOUT  # T4 commits, then the response is lost
    action = _submit(gateway_engine, tenant, 1_000)

    result = _dispatcher(gateway_engine, executor).dispatch(tenant.tenant_id, action)

    # The conditional EXECUTING -> UNKNOWN update hit zero rows; nothing was overwritten.
    assert result.state is ActionState.SUCCEEDED
    assert _state(module_engine, action.id) is ActionState.SUCCEEDED
    assert "action.outcome_unknown" not in _events(module_engine, action.id)
    assert len(_refunds(module_engine, tenant)) == 1


# --- the executor's HTTP route against the database ---------------------------------------


@pytest.fixture
def executor_client(executor_engine: Engine) -> Iterator[TestClient]:
    settings = Settings(
        database_url=executor_engine.url.render_as_string(hide_password=False),
        executor_token=SecretStr(TOKEN),
    )
    with TestClient(create_executor_app(settings)) as client:
        yield client


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Bearer wrong-token-" + "0" * 32}, {"Authorization": TOKEN}],
    ids=["missing", "wrong", "no-scheme"],
)
def test_executor_rejects_bad_tokens_without_any_database_change(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_client: TestClient,
    tenant: Tenant,
    headers: dict[str, str],
) -> None:
    action, grant_id = _authorized_with_grant(gateway_engine, tenant)
    audit_before = _scalar(module_engine, "SELECT count(*) FROM audit_events")

    response = executor_client.post(
        EXECUTIONS_PATH, json={"grant_id": str(grant_id)}, headers=headers
    )

    assert response.status_code == 401
    assert _grant(module_engine, grant_id).status == "ISSUED"
    assert _state(module_engine, action.id) is ActionState.EXECUTING
    assert _scalar(module_engine, "SELECT count(*) FROM audit_events") == audit_before
    _assert_no_effect(module_engine, tenant)


def test_executor_route_executes_with_the_right_token(
    module_engine: Engine, gateway_engine: Engine, executor_client: TestClient, tenant: Tenant
) -> None:
    action, grant_id = _authorized_with_grant(gateway_engine, tenant)
    auth = {"Authorization": f"Bearer {TOKEN}"}

    response = executor_client.post(EXECUTIONS_PATH, json={"grant_id": str(grant_id)}, headers=auth)
    again = executor_client.post(EXECUTIONS_PATH, json={"grant_id": str(grant_id)}, headers=auth)
    unknown = executor_client.post(
        EXECUTIONS_PATH, json={"grant_id": str(uuid.uuid4())}, headers=auth
    )

    assert response.status_code == 200
    assert response.json() == {
        "grant_id": str(grant_id),
        "request_id": str(action.id),
        "state": "SUCCEEDED",
        "reason_code": "EXECUTED",
    }
    assert (again.status_code, unknown.status_code) == (409, 409)
    assert again.content == unknown.content
    assert len(_refunds(module_engine, tenant)) == 1


# --- service logins and their privileges --------------------------------------------------


def test_service_logins_have_no_elevated_attributes(module_engine: Engine) -> None:
    with module_engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT rolname, rolcanlogin, rolsuper, rolcreaterole, rolcreatedb, "
                "rolbypassrls, rolreplication, rolinherit, rolconfig "
                "FROM pg_catalog.pg_roles WHERE rolname = ANY(:names)"
            ),
            {"names": [login.name for login in LOGINS]},
        ).all()
        memberships = connection.execute(
            text(
                "SELECT m.rolname AS member, g.rolname AS grp FROM pg_catalog.pg_auth_members a "
                "JOIN pg_catalog.pg_roles m ON m.oid = a.member "
                "JOIN pg_catalog.pg_roles g ON g.oid = a.roleid "
                "WHERE m.rolname = ANY(:names)"
            ),
            {"names": [login.name for login in LOGINS]},
        ).all()
    assert {r.rolname for r in rows} == {login.name for login in LOGINS}
    for row in rows:
        assert (row.rolcanlogin, row.rolsuper, row.rolcreaterole, row.rolcreatedb) == (
            True,
            False,
            False,
            False,
        )
        assert (row.rolbypassrls, row.rolreplication, row.rolinherit) == (False, False, True)
        assert f"lock_timeout={LOCK_TIMEOUT}" in (row.rolconfig or [])
    assert {(m.member, m.grp) for m in memberships} == {
        (GATEWAY_LOGIN.name, GATEWAY_LOGIN.group),
        (EXECUTOR_LOGIN.name, EXECUTOR_LOGIN.group),
        (CONSOLE_LOGIN.name, CONSOLE_LOGIN.group),
    }


@pytest.mark.parametrize("engine_name", ["gateway_engine", "executor_engine"])
def test_service_engines_really_connect_as_their_login(
    request: pytest.FixtureRequest, engine_name: str
) -> None:
    engine: Engine = request.getfixturevalue(engine_name)
    user, superuser = _one(
        engine, "SELECT current_user, usesuper FROM pg_user WHERE usename = current_user"
    )
    expected = GATEWAY_LOGIN.name if engine_name == "gateway_engine" else EXECUTOR_LOGIN.name
    assert (user, superuser) == (expected, False)


def test_bootstrap_logins_is_idempotent(
    module_engine: Engine, service_logins: dict[str, SecretStr], gateway_engine: Engine
) -> None:
    with module_engine.begin() as connection:
        done = bootstrap_logins(connection, service_logins)
    assert done == ["gateway_app", "executor_app", "console_app"]
    assert _scalar(gateway_engine, "SELECT 1") == 1  # same password still works


def test_wrong_password_cannot_log_in(module_database_url: str) -> None:
    url = login_url(module_database_url, GATEWAY_LOGIN.name, SecretStr("wrong-" + "x" * 20))
    engine = create_engine(url)
    try:
        with pytest.raises(DBAPIError), engine.connect():
            pass
    finally:
        engine.dispose()


def _expect_denied(engine: Engine, sql: str, **params: Any) -> None:
    with engine.connect() as connection, pytest.raises(DBAPIError) as excinfo:
        connection.execute(text(sql), params)
    assert getattr(excinfo.value.orig, "sqlstate", None) == INSUFFICIENT_PRIVILEGE


def test_gateway_login_cannot_cause_effects(gateway_engine: Engine, tenant: Tenant) -> None:
    action = _submit(gateway_engine, tenant, 500)
    _expect_denied(
        gateway_engine,
        "INSERT INTO refunds (tenant_id, order_id, amount_minor, currency, action_request_id) "
        "VALUES (:t, :o, 1, 'EUR', :r)",
        t=tenant.tenant_id,
        o=tenant.order_id,
        r=action.id,
    )
    _expect_denied(
        gateway_engine,
        "UPDATE orders SET refunded_minor = refunded_minor + 1 WHERE id = :o",
        o=tenant.order_id,
    )
    _expect_denied(
        gateway_engine,
        "UPDATE execution_grants SET consumed_at = clock_timestamp() WHERE tenant_id = :t",
        t=tenant.tenant_id,
    )


def test_executor_login_cannot_decide_or_read_credentials(
    executor_engine: Engine, tenant: Tenant
) -> None:
    _expect_denied(executor_engine, "INSERT INTO action_requests (id) VALUES (gen_random_uuid())")
    _expect_denied(executor_engine, "SELECT count(*) FROM api_credentials")
    _expect_denied(
        executor_engine,
        "UPDATE policy_versions SET status = 'revoked', revoked_at = clock_timestamp() "
        "WHERE id = :p",
        p=tenant.policy_id,
    )
    _expect_denied(
        executor_engine,
        "INSERT INTO execution_grants (tenant_id, action_request_id, fingerprint, status, "
        "expires_at) VALUES (:t, gen_random_uuid(), repeat('0', 64), 'ISSUED', "
        "clock_timestamp() + interval '1 minute')",
        t=tenant.tenant_id,
    )


# --- schema: execution_grants and refunds -------------------------------------------------


def _expect_sqlstate(
    admin: Engine, sql: str, sqlstate: str, constraint: str | None, **p: Any
) -> None:
    with admin.connect() as connection, pytest.raises(DBAPIError) as excinfo:
        connection.execute(text(sql), p)
    orig = excinfo.value.orig
    assert getattr(orig, "sqlstate", None) == sqlstate, orig
    if constraint is not None:
        assert getattr(getattr(orig, "diag", None), "constraint_name", None) == constraint, orig


@pytest.mark.parametrize(
    ("sql", "constraint"),
    [
        (
            "UPDATE execution_grants SET status = 'ISSUED', consumed_at = NULL WHERE id = :g",
            "execution_grants_status_transition",
        ),
        (
            "UPDATE execution_grants SET status = 'EXPIRED', consumed_at = NULL WHERE id = :g",
            "execution_grants_status_transition",
        ),
        (
            "UPDATE execution_grants SET fingerprint = repeat('b', 64) WHERE id = :g",
            "execution_grants_immutable",
        ),
        (
            "UPDATE execution_grants SET expires_at = expires_at + interval '1 hour' WHERE id = :g",
            "execution_grants_immutable",
        ),
    ],
    ids=["re-arm", "consumed-to-expired", "fingerprint", "extend"],
)
def test_consumed_grant_can_never_change_even_for_the_owner(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    sql: str,
    constraint: str,
) -> None:
    _action, grant_id = _authorized_with_grant(gateway_engine, tenant)
    assert _t4(executor_engine, grant_id).state is ActionState.SUCCEEDED

    _expect_sqlstate(module_engine, sql, CHECK_VIOLATION, constraint, g=grant_id)


_GRANT_INSERT = (
    "INSERT INTO execution_grants (tenant_id, action_request_id, fingerprint, status, "
    "expires_at, consumed_at) VALUES ({tenant}, :r, {fingerprint}, {status}, {expires}, NULL)"
)
_VALID = {
    "tenant": ":t",
    "fingerprint": "repeat('0', 64)",
    "status": "'ISSUED'",
    "expires": "clock_timestamp() + interval '1 minute'",
}


@pytest.mark.parametrize(
    ("overrides", "sqlstate", "constraint"),
    [
        ({"status": "'CONSUMED'"}, CHECK_VIOLATION, "ck_execution_grants_consumed_at"),
        ({"status": "'USED'"}, CHECK_VIOLATION, "ck_execution_grants_status"),
        (
            {"fingerprint": "repeat('A', 64)"},
            CHECK_VIOLATION,
            "ck_execution_grants_fingerprint_hex",
        ),
        (
            {"expires": "clock_timestamp() - interval '1 second'"},
            CHECK_VIOLATION,
            "ck_execution_grants_expiry_order",
        ),
        (
            {"tenant": "gen_random_uuid()"},
            FOREIGN_KEY_VIOLATION,
            "fk_execution_grants_request",
        ),
        ({}, UNIQUE_VIOLATION, "uq_execution_grants_action_request_id"),
    ],
    ids=["consumed-without-time", "status", "hex", "expiry-order", "cross-tenant", "unique"],
)
def test_grant_insert_constraints(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    overrides: dict[str, str],
    sqlstate: str,
    constraint: str,
) -> None:
    action = _submit(gateway_engine, tenant, 1_000)
    if sqlstate == UNIQUE_VIOLATION:
        _issue(gateway_engine, tenant, action)  # the one grant this request may have
    # Only the fixed SQL fragments above are formatted in; values are bound.
    sql = _GRANT_INSERT.format(**(_VALID | overrides))
    _expect_sqlstate(module_engine, sql, sqlstate, constraint, t=tenant.tenant_id, r=action.id)


def test_refund_must_belong_to_a_request_of_its_tenant(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant
) -> None:
    other = make_tenant(module_engine)
    foreign = _submit(gateway_engine, other, 100)
    for request_id in (uuid.uuid4(), foreign.id):
        _expect_sqlstate(
            module_engine,
            "INSERT INTO refunds (tenant_id, order_id, amount_minor, currency, "
            "action_request_id) VALUES (:t, :o, 1, 'EUR', :r)",
            FOREIGN_KEY_VIOLATION,
            "fk_refunds_tenant_request",
            t=tenant.tenant_id,
            o=tenant.order_id,
            r=request_id,
        )


def test_downgrade_to_0005_and_back(fresh_database_url: str) -> None:
    engine = create_engine(fresh_database_url)
    exists = text(
        "SELECT to_regclass('public.execution_grants') IS NOT NULL, "
        "to_regprocedure('public.execution_grants_guard()') IS NOT NULL, "
        "EXISTS (SELECT 1 FROM pg_catalog.pg_constraint "
        "WHERE conname = 'fk_refunds_tenant_request')"
    )
    try:
        migrate(fresh_database_url)
        downgrade(fresh_database_url, "0005_action_requests")
        with engine.connect() as connection:
            assert tuple(connection.execute(exists).one()) == (False, False, False)
        migrate(fresh_database_url)
        with engine.connect() as connection:
            assert tuple(connection.execute(exists).one()) == (True, True, True)
    finally:
        engine.dispose()
