"""Integration: read-only tools bypass the executor (TASK-013, transaction R). Owner-run.

- an in-scope `orders.read` is served by the gateway in R: SUCCEEDED, the result in the
  response, no grant, no executor call, `action.read_served` without result data;
- a replay returns the stored state with the result re-read now (same scoping), writes
  no event and changes no state;
- the 0010 trigger: AUTHORIZED -> SUCCEEDED only for a read-only tool without a grant,
  as gateway_app or even the owner;
- the executor refuses a grant planted for a read-only request: FAILED INTEGRITY_ERROR;
- the reconciler expires an AUTHORIZED read-only request that R never served (R5);
- migration 0010 downgrades to 0009 and back.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import datetime
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text

from agentguard.domain.actions import ActionState
from agentguard.domain.execution import ReasonCode
from agentguard.domain.tools import validate_tool_call
from agentguard.persistence.actions import StoredAction, submit_action
from agentguard.persistence.reconcile import ReconcileOutcome, run_reconciliation
from tests.integration.dbutil import (
    CHECK_VIOLATION,
    GATEWAY,
    downgrade,
    expect_sqlstate,
    migrate,
    set_local_role,
)
from tests.integration.faults import api_key, bearer, gateway, read_body, refund_body
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    ALLOW_AMOUNT,
    enable_pause_points,
    grant_status,
    state,
    t4,
)
from tests.integration.services import InProcessExecutor, Tenant, make_tenant

pytestmark = pytest.mark.integration

ORDER_TOTAL = 9_000
RESULT_KEYS = {"id", "status", "currency", "total_minor", "refunded_minor"}


@pytest.fixture(autouse=True)
def _pause_points(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from enable_pause_points(monkeypatch)


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=ORDER_TOTAL)


@pytest.fixture
def executor(executor_engine: Engine) -> InProcessExecutor:
    return InProcessExecutor(executor_engine)


@pytest.fixture
def client(gateway_engine: Engine, executor: InProcessExecutor) -> Iterator[TestClient]:
    with gateway(gateway_engine, executor) as test_client:
        yield test_client


@pytest.fixture
def key(module_engine: Engine, tenant: Tenant) -> str:
    return api_key(module_engine, tenant.agent)


def _post(client: TestClient, key: str, body: dict[str, Any], idem: str) -> Any:
    return client.post("/v1/actions", json=body, headers=bearer(key, **{"Idempotency-Key": idem}))


def _events(admin: Engine, request_id: uuid.UUID) -> list[tuple[str, dict[str, Any]]]:
    with admin.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT event_type, actor_type, actor_id, payload FROM audit_events "
                "WHERE payload->>'request_id' = :r ORDER BY id"
            ),
            {"r": str(request_id)},
        ).all()
    return [(row.event_type, dict(row.payload)) for row in rows]


def _grant_count(admin: Engine, request_id: uuid.UUID) -> int:
    with admin.connect() as connection:
        count: int = connection.execute(
            text("SELECT count(*) FROM execution_grants WHERE action_request_id = :r"),
            {"r": request_id},
        ).scalar_one()
    return count


def _unserved_read(gateway_engine: Engine, tenant: Tenant) -> StoredAction:
    """T1 for an in-scope orders.read, without R (as if the gateway died after T1)."""
    call = validate_tool_call("orders.read", 1, {"order_id": str(tenant.order_id)})
    with gateway_engine.begin() as connection:
        result = submit_action(
            connection, tenant.agent, call, f"r-{uuid.uuid4().hex}", uuid.uuid4()
        )
    assert result.action.state is ActionState.AUTHORIZED
    return result.action


# --- served by R ----------------------------------------------------------------------------


def test_an_in_scope_read_is_served_without_grant_or_executor(
    module_engine: Engine, client: TestClient, key: str, tenant: Tenant, executor: InProcessExecutor
) -> None:
    response = _post(client, key, read_body(tenant.order_id), "read-1")

    assert response.status_code == 201
    body = response.json()
    assert body["state"] == "SUCCEEDED"
    assert body["decision"]["reason_code"] == "ORDER_READ_IN_SCOPE"
    assert set(body["result"]) == RESULT_KEYS
    assert body["result"] == {
        "id": str(tenant.order_id),
        "status": "NOT_REFUNDED",
        "currency": "EUR",
        "total_minor": ORDER_TOTAL,
        "refunded_minor": 0,
    }
    # The request's correlation id (TASK-010), not its id.
    assert response.headers["X-Correlation-Id"] == body["correlation_id"]
    request_id = uuid.UUID(body["id"])
    assert executor.calls == []
    assert _grant_count(module_engine, request_id) == 0
    events = _events(module_engine, request_id)
    assert [e for e, _ in events] == ["action.requested", "action.read_served"]
    assert events[1][1] == {"request_id": str(request_id), "reason_code": "READ_SERVED"}
    assert str(ORDER_TOTAL) not in str(events)  # the result is never persisted
    # GET reports the state only.
    fetched = client.get(f"/v1/actions/{request_id}", headers=bearer(key)).json()
    assert fetched["state"] == "SUCCEEDED" and "result" not in fetched
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_a_replay_re_reads_the_result_and_writes_nothing(
    module_engine: Engine, client: TestClient, key: str, tenant: Tenant
) -> None:
    first = _post(client, key, read_body(tenant.order_id), "read-replay").json()
    request_id = uuid.UUID(first["id"])
    refund = _post(client, key, refund_body(tenant.order_id, ALLOW_AMOUNT), "refund-between")
    assert refund.json()["state"] == "SUCCEEDED"
    events_before = _events(module_engine, request_id)

    replay = _post(client, key, read_body(tenant.order_id), "read-replay")

    assert replay.status_code == 200
    assert (replay.json()["id"], replay.json()["state"]) == (str(request_id), "SUCCEEDED")
    assert replay.json()["result"]["refunded_minor"] == ALLOW_AMOUNT  # read now, not stored
    assert replay.json()["result"]["status"] == "PARTIALLY_REFUNDED"
    assert _events(module_engine, request_id) == events_before
    assert state(module_engine, request_id) is ActionState.SUCCEEDED
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_an_out_of_scope_read_is_denied_with_a_null_result(
    module_engine: Engine, client: TestClient, key: str, tenant: Tenant, first_seed_counts: Any
) -> None:
    other = make_tenant(module_engine)  # an order the agent cannot see
    response = _post(client, key, read_body(other.order_id), "read-other")
    assert response.status_code == 201
    body = response.json()
    assert (body["state"], body["result"]) == ("DENIED", None)
    assert body["decision"]["reason_code"] == "NO_MATCHING_RULE"
    assert str(other.total_minor) not in response.text
    replay = _post(client, key, read_body(other.order_id), "read-other")
    assert (replay.status_code, replay.json()["result"]) == (200, None)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- the trigger (0010) ---------------------------------------------------------------------


_SUCCEED = "UPDATE action_requests SET state = 'SUCCEEDED' WHERE id = :id"


def _plant_grant(admin: Engine, action: StoredAction, tenant: Tenant) -> uuid.UUID:
    """A grant T3 would never issue (superuser): for the guards' sake only."""
    with admin.begin() as connection:
        grant_id: uuid.UUID = connection.execute(
            text(
                "INSERT INTO execution_grants "
                "(tenant_id, action_request_id, fingerprint, status, expires_at) "
                "SELECT tenant_id, id, args_fingerprint, 'ISSUED', "
                "clock_timestamp() + interval '5 minutes' "
                "FROM action_requests WHERE id = :id RETURNING id"
            ),
            {"id": action.id},
        ).scalar_one()
    return grant_id


def test_the_gateway_may_succeed_a_grantless_read_only_request(
    gateway_engine: Engine, tenant: Tenant
) -> None:
    action = _unserved_read(gateway_engine, tenant)
    with gateway_engine.begin() as connection:
        updated = connection.execute(text(_SUCCEED), {"id": action.id}).rowcount
    assert updated == 1


def test_the_trigger_rejects_succeeded_for_a_read_only_request_with_a_grant(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant
) -> None:
    action = _unserved_read(gateway_engine, tenant)
    _plant_grant(module_engine, action, tenant)
    for role in (GATEWAY, None):  # gateway_app's group, then the owner
        with module_engine.connect() as connection, connection.begin():
            if role is not None:
                set_local_role(connection, role)
            expect_sqlstate(
                connection,
                _SUCCEED,
                {"id": action.id},
                CHECK_VIOLATION,
                "action_requests_read_only_success",
            )
    assert state(module_engine, action.id) is ActionState.AUTHORIZED


# --- the executor refuses read-only grants --------------------------------------------------


def test_the_executor_turns_a_planted_read_only_grant_into_failed_integrity_error(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action = _unserved_read(gateway_engine, tenant)
    grant_id = _plant_grant(module_engine, action, tenant)
    with module_engine.begin() as connection:
        connection.execute(
            text("UPDATE action_requests SET state = 'EXECUTING' WHERE id = :id"),
            {"id": action.id},
        )

    outcome = t4(executor_engine, grant_id)

    assert (outcome.decided, outcome.state, outcome.reason_code) == (
        True,
        ActionState.FAILED,
        ReasonCode.INTEGRITY_ERROR,
    )
    assert state(module_engine, action.id) is ActionState.FAILED
    assert grant_status(module_engine, grant_id) != "ISSUED"
    # The planted grant breaks invariant 6 and the chain on purpose: checked by name.
    with module_engine.connect() as connection:
        refunds = connection.execute(
            text("SELECT count(*) FROM refunds WHERE tenant_id = :t"), {"t": tenant.tenant_id}
        ).scalar_one()
    assert refunds == 0


# --- the reconciler (R5) --------------------------------------------------------------------


def test_the_reconciler_expires_an_unserved_read(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant
) -> None:
    action = _unserved_read(gateway_engine, tenant)
    outcomes: list[ReconcileOutcome] = []
    summary = run_reconciliation(
        module_engine,
        tenant_slug=tenant.slug,
        limit=10,
        grace=datetime.timedelta(0),
        dry_run=False,
        emit=outcomes.append,
    )
    assert summary is not None and summary.anomalies == 0
    assert [(o.request_id, o.to_state, o.reason_code) for o in outcomes] == [
        (action.id, ActionState.EXPIRED, "DISPATCH_ABANDONED")
    ]
    assert [e for e, _ in _events(module_engine, action.id)] == [
        "action.requested",
        "action.expired",
    ]
    assert _grant_count(module_engine, action.id) == 0
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- migration 0010 round trip --------------------------------------------------------------


def test_0010_downgrades_and_upgrades_again(fresh_database_url: str) -> None:
    migrate(fresh_database_url)
    engine = create_engine(fresh_database_url)
    try:
        downgrade(fresh_database_url, "0009_policy_admin_revocation")
        with engine.connect() as connection:
            columns = connection.execute(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_name = 'tool_definitions'"
                )
            ).scalars()
            assert "read_only" not in set(columns)
            guard = connection.execute(
                text("SELECT prosrc FROM pg_proc WHERE proname = 'action_requests_guard'")
            ).scalar_one()
            assert "action_requests_read_only_success" not in guard
        migrate(fresh_database_url)
        with engine.connect() as connection:
            guard = connection.execute(
                text("SELECT prosrc FROM pg_proc WHERE proname = 'action_requests_guard'")
            ).scalar_one()
            assert "action_requests_read_only_success" in guard
    finally:
        engine.dispose()


def test_seed_marks_only_orders_read_read_only(
    module_engine: Engine, first_seed_counts: Any
) -> None:
    with module_engine.connect() as connection:
        rows = connection.execute(
            text("SELECT tool_id, version, read_only FROM tool_definitions ORDER BY tool_id")
        ).all()
    assert [(r.tool_id, r.version, r.read_only) for r in rows] == [
        ("orders.read", 1, True),
        ("refund.create", 1, False),
    ]
