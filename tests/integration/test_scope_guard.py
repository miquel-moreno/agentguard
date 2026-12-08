"""Integration: the non-configurable tenant/scope guard and its T4 revalidation (TASK-015).

External audit 2026-12-08, H03 (gate C3): a valid, published policy whose rules omit
`subject_in_scope` / `resource_tenant_matches` must still never authorize an order of
another customer of the same tenant (or of another tenant, or a nonexistent one), for
`allow`, `require_approval` and read-only tools alike. The scope is checked at the
decision (T1) and again at the linearization point (T4; contract C2 = A): a scope lost
between T1 and T4 ends the request `REVOKED RESOURCE_OUT_OF_SCOPE`, without an effect
and without consuming the grant. A scope change that commits after T4's check does not
stop that T4. Revoking an API key blocks new calls only (ADR-002, "Revocation").

Everything runs through the real code paths: the gateway app as `gateway_app`, T4 as
`executor_app` (in-process executor client), keys and approvals as in production. The
superuser only sets up isolated tenants, removes a scope row (the operational change
under test) and observes. Every test ends with `assert_global_invariants`.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.cli import keys as keys_cli
from agentguard.cli.keys import issue_key
from agentguard.domain.actions import ActionState
from agentguard.domain.canonical import JsonValue
from agentguard.domain.execution import ReasonCode
from agentguard.executor.service import ExecutionOutcome
from agentguard.testing import hooks
from agentguard.testing.hooks import Gate
from tests.integration.faults import bearer, gateway, read_body, refund_body
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    ALLOW_AMOUNT,
    APPROVAL_AMOUNT,
    approval_of,
    assert_valid_chain,
    authorized,
    enable_pause_points,
    grant_count,
    grant_status,
    issue,
    refund_count,
    scalar,
    state,
    t4,
)
from tests.integration.services import InProcessExecutor, Tenant, make_reviewer, make_tenant

pytestmark = pytest.mark.integration

GUARD = "RESOURCE_OUT_OF_SCOPE"
ORDER_TOTAL = 12_000
RESULT_TIMEOUT = 30  # seconds


def _only_tool_is(effect: str, tool: str) -> dict[str, JsonValue]:
    """A valid policy: one rule with only `tool_is`, no scope or tenant condition."""
    return {
        "schema_version": 1,
        "rules": [
            {
                "id": "only-tool",
                "effect": effect,
                "reason_code": "ONLY_TOOL",
                "conditions": [{"type": "tool_is", "value": tool}],
            }
        ],
    }


ALLOW_REFUND = _only_tool_is("allow", "refund.create")
APPROVE_REFUND = _only_tool_is("require_approval", "refund.create")
ALLOW_READ = _only_tool_is("allow", "orders.read")


# --- fixtures and helpers -----------------------------------------------------------------


@pytest.fixture(autouse=True)
def _pause_points(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from enable_pause_points(monkeypatch)


@pytest.fixture
def executor(executor_engine: Engine) -> InProcessExecutor:
    return InProcessExecutor(executor_engine)


@pytest.fixture
def client(gateway_engine: Engine, executor: InProcessExecutor) -> Iterator[TestClient]:
    with gateway(gateway_engine, executor) as test_client:
        yield test_client


def _tenant(admin: Engine, document: dict[str, JsonValue] | None = None) -> Tenant:
    return make_tenant(admin, total_minor=ORDER_TOTAL, document=document)


def _key(admin: Engine, principal: Principal) -> str:
    with admin.begin() as connection:
        return issue_key(
            connection, principal.tenant_slug, principal.principal_type, principal.name
        ).key.value


def _unscoped_order(admin: Engine, tenant: Tenant) -> uuid.UUID:
    """An order of the tenant whose customer is in no agent's scope (superuser)."""
    customer_id, order_id = uuid.uuid4(), uuid.uuid4()
    with admin.begin() as connection:
        connection.execute(
            text("INSERT INTO customers (id, tenant_id, name) VALUES (:c, :t, 'other')"),
            {"c": customer_id, "t": tenant.tenant_id},
        )
        connection.execute(
            text(
                "INSERT INTO orders (id, tenant_id, customer_id, total_minor, currency) "
                "VALUES (:o, :t, :c, :total, 'EUR')"
            ),
            {"o": order_id, "t": tenant.tenant_id, "c": customer_id, "total": ORDER_TOTAL},
        )
    return order_id


def _remove_scope(admin: Engine, tenant: Tenant) -> None:
    """Take the customer of `tenant.order_id` out of the agent's scope (superuser)."""
    with admin.begin() as connection:
        removed = connection.execute(
            text(
                "DELETE FROM agent_subject_scopes WHERE tenant_id = :t AND agent_id = :a "
                "AND customer_id = (SELECT customer_id FROM orders WHERE id = :o)"
            ),
            {"t": tenant.tenant_id, "a": tenant.agent.principal_id, "o": tenant.order_id},
        ).rowcount
    assert removed == 1


def _post(client: TestClient, key: str, body: dict[str, Any]) -> Any:
    return client.post(
        "/v1/actions",
        json=body,
        headers=bearer(key, **{"Idempotency-Key": f"scope-{uuid.uuid4().hex}"}),
    )


def _refunded(admin: Engine, order_id: uuid.UUID) -> int:
    refunded: int = scalar(admin, "SELECT refunded_minor FROM orders WHERE id = :o", o=order_id)
    return refunded


def _event_types(admin: Engine, request_id: uuid.UUID) -> list[str]:
    with admin.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT event_type FROM audit_events WHERE payload->>'request_id' = :r ORDER BY id"
            ),
            {"r": str(request_id)},
        ).all()
    return [row.event_type for row in rows]


def _last_event(admin: Engine, request_id: uuid.UUID) -> Any:
    with admin.connect() as connection:
        return connection.execute(
            text(
                "SELECT event_type, actor_type, actor_id, payload FROM audit_events "
                "WHERE payload->>'request_id' = :r ORDER BY id DESC LIMIT 1"
            ),
            {"r": str(request_id)},
        ).one()


def _approvals_of(admin: Engine, request_id: uuid.UUID) -> int:
    count: int = scalar(
        admin, "SELECT count(*) FROM approvals WHERE action_request_id = :r", r=request_id
    )
    return count


def _guard_decision(tenant: Tenant) -> dict[str, JsonValue]:
    return {
        "effect": "deny",
        "reason_code": GUARD,
        "rule_id": None,
        "policy_version_id": str(tenant.policy_id),
    }


def _without_ids(body: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in body.items() if k not in {"id", "correlation_id"}}


def _assert_denied_without_trace(
    admin: Engine, tenant: Tenant, executor: InProcessExecutor, response: Any
) -> uuid.UUID:
    """201 DENIED by the guard; no grant, approval, executor call or refund; chain ok."""
    assert response.status_code == 201
    body = response.json()
    assert body["state"] == "DENIED"
    assert body["decision"] == _guard_decision(tenant)
    request_id = uuid.UUID(body["id"])
    assert grant_count(admin, request_id) == 0
    assert _approvals_of(admin, request_id) == 0
    assert executor.calls == []
    assert _event_types(admin, request_id) == ["action.requested"]
    assert_valid_chain(admin, tenant, request_id, ActionState.DENIED)
    return request_id


# --- I1-I4: the guard at the decision (T1), through HTTP -----------------------------------


def test_i1_allow_without_scope_conditions_denies_another_customers_order(
    module_engine: Engine, client: TestClient, executor: InProcessExecutor
) -> None:
    tenant = _tenant(module_engine, ALLOW_REFUND)
    other_customer = _unscoped_order(module_engine, tenant)

    response = _post(
        client, _key(module_engine, tenant.agent), refund_body(other_customer, ALLOW_AMOUNT)
    )

    _assert_denied_without_trace(module_engine, tenant, executor, response)
    assert refund_count(module_engine, tenant.tenant_id) == 0
    assert _refunded(module_engine, other_customer) == 0
    assert _refunded(module_engine, tenant.order_id) == 0
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_i2_require_approval_without_scope_conditions_denies_without_an_approval(
    module_engine: Engine, client: TestClient, executor: InProcessExecutor
) -> None:
    tenant = _tenant(module_engine, APPROVE_REFUND)
    other_customer = _unscoped_order(module_engine, tenant)

    response = _post(
        client, _key(module_engine, tenant.agent), refund_body(other_customer, APPROVAL_AMOUNT)
    )

    _assert_denied_without_trace(module_engine, tenant, executor, response)
    count = scalar(
        module_engine, "SELECT count(*) FROM approvals WHERE tenant_id = :t", t=tenant.tenant_id
    )
    assert count == 0
    assert refund_count(module_engine, tenant.tenant_id) == 0
    assert _refunded(module_engine, other_customer) == 0
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


@pytest.mark.parametrize(
    ("document", "body"),
    [
        (ALLOW_REFUND, lambda order_id: refund_body(order_id, ALLOW_AMOUNT)),
        (ALLOW_READ, read_body),
    ],
    ids=["refund", "orders-read"],
)
def test_i3_other_tenant_other_customer_and_missing_orders_look_identical(
    module_engine: Engine,
    client: TestClient,
    executor: InProcessExecutor,
    document: dict[str, JsonValue],
    body: Any,
) -> None:
    tenant = _tenant(module_engine, document)
    other_tenant = _tenant(module_engine, document)
    key = _key(module_engine, tenant.agent)
    targets = {
        "other-tenant": other_tenant.order_id,
        "other-customer": _unscoped_order(module_engine, tenant),
        "missing": uuid.uuid4(),
    }

    responses = {name: _post(client, key, body(order_id)) for name, order_id in targets.items()}

    statuses = {name: r.status_code for name, r in responses.items()}
    assert set(statuses.values()) == {201}, statuses
    shapes = {name: _without_ids(r.json()) for name, r in responses.items()}
    first = shapes["other-tenant"]
    assert all(shape == first for shape in shapes.values()), shapes
    assert first["state"] == "DENIED"
    assert first["decision"] == _guard_decision(tenant)
    assert first.get("result") is None  # orders.read: nothing served, nothing leaked
    for name, response in responses.items():
        _assert_denied_without_trace(module_engine, tenant, executor, response)
        assert str(targets[name]) not in response.text  # nothing about the order echoed
    for order_id in (other_tenant.order_id, targets["other-customer"]):
        assert _refunded(module_engine, order_id) == 0
    assert refund_count(module_engine, other_tenant.tenant_id) == 0
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)
    assert_global_invariants(module_engine, other_tenant.slug, other_tenant.tenant_id)


def test_i4_the_minimal_policy_still_refunds_an_in_scope_order(
    module_engine: Engine, client: TestClient, executor: InProcessExecutor
) -> None:
    tenant = _tenant(module_engine, ALLOW_REFUND)

    response = _post(
        client, _key(module_engine, tenant.agent), refund_body(tenant.order_id, ALLOW_AMOUNT)
    )

    assert response.status_code == 201
    body = response.json()
    assert body["state"] == "SUCCEEDED"
    assert body["decision"]["reason_code"] == "ONLY_TOOL"
    request_id = uuid.UUID(body["id"])
    assert len(executor.calls) == 1
    assert refund_count(module_engine, tenant.tenant_id) == 1
    assert _refunded(module_engine, tenant.order_id) == ALLOW_AMOUNT
    [grant_id] = executor.calls
    assert grant_status(module_engine, grant_id) == "CONSUMED"
    assert_valid_chain(module_engine, tenant, request_id, ActionState.SUCCEEDED)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I5-I6: scope lost between T1 and T4 ---------------------------------------------------


def _assert_revoked_out_of_scope(
    admin: Engine, tenant: Tenant, request_id: uuid.UUID, grant_id: uuid.UUID
) -> None:
    assert state(admin, request_id) is ActionState.REVOKED
    assert grant_status(admin, grant_id) == "EXPIRED"  # never CONSUMED
    assert refund_count(admin, tenant.tenant_id) == 0
    assert _refunded(admin, tenant.order_id) == 0
    last = _last_event(admin, request_id)
    assert (last.event_type, last.actor_type, last.actor_id) == (
        "action.revoked",
        "service",
        "executor",
    )
    assert last.payload["reason_code"] == GUARD
    assert last.payload["grant_id"] == str(grant_id)
    assert_valid_chain(admin, tenant, request_id, ActionState.REVOKED)
    assert_global_invariants(admin, tenant.slug, tenant.tenant_id)


def test_i5_scope_lost_while_pending_approval_revokes_at_t4_without_effect(
    module_engine: Engine, client: TestClient, executor: InProcessExecutor
) -> None:
    tenant = _tenant(module_engine)  # demo policy: 5001-20000 require approval
    reviewer = make_reviewer(module_engine, tenant, "reviewer-1")
    created = _post(
        client, _key(module_engine, tenant.agent), refund_body(tenant.order_id, APPROVAL_AMOUNT)
    )
    assert (created.status_code, created.json()["state"]) == (201, "PENDING_APPROVAL")
    request_id = uuid.UUID(created.json()["id"])
    approval_id, _ = approval_of(module_engine, request_id)

    _remove_scope(module_engine, tenant)
    approved = client.post(
        f"/v1/approvals/{approval_id}/approve", headers=bearer(_key(module_engine, reviewer))
    )

    assert approved.status_code == 200
    assert approved.json() == {
        "approval_id": str(approval_id),
        "approval_status": "APPROVED",
        "request_id": str(request_id),
        "state": "REVOKED",
        "reason_code": GUARD,
    }
    [grant_id] = executor.calls  # T2 and T3 do not check the scope: T4 is the authority
    assert _event_types(module_engine, request_id) == [
        "action.requested",
        "action.approval_requested",
        "action.approved",
        "action.grant_issued",
        "action.revoked",
    ]
    _assert_revoked_out_of_scope(module_engine, tenant, request_id, grant_id)


def test_i6_scope_lost_while_t4_holds_its_locks_revokes_without_effect(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine
) -> None:
    tenant = _tenant(module_engine)
    action = authorized(gateway_engine, tenant)
    grant_id = issue(gateway_engine, tenant, action)
    gate = Gate()

    with hooks.installed({hooks.T4_AFTER_LOCKS: gate}), ThreadPoolExecutor(1) as pool:
        running = pool.submit(t4, executor_engine, grant_id)
        gate.wait_reached()  # every lock held, no check made yet
        _remove_scope(module_engine, tenant)
        gate.release()
        outcome: ExecutionOutcome = running.result(timeout=RESULT_TIMEOUT)

    assert (outcome.decided, outcome.state, outcome.reason_code) == (
        True,
        ActionState.REVOKED,
        ReasonCode.RESOURCE_OUT_OF_SCOPE,
    )
    _assert_revoked_out_of_scope(module_engine, tenant, action.id, grant_id)


def test_a_scope_change_after_t4s_check_does_not_stop_that_t4(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine
) -> None:
    # Contract C2 = A: T4 is the linearization point. A scope removal that commits after
    # T4's check (here: while T4 waits before its commit) does not undo that T4.
    tenant = _tenant(module_engine)
    action = authorized(gateway_engine, tenant)
    grant_id = issue(gateway_engine, tenant, action)
    gate = Gate()

    with hooks.installed({hooks.T4_BEFORE_COMMIT: gate}), ThreadPoolExecutor(1) as pool:
        running = pool.submit(t4, executor_engine, grant_id)
        gate.wait_reached()
        _remove_scope(module_engine, tenant)
        gate.release()
        outcome: ExecutionOutcome = running.result(timeout=RESULT_TIMEOUT)

    assert (outcome.state, outcome.reason_code) == (ActionState.SUCCEEDED, ReasonCode.EXECUTED)
    assert grant_status(module_engine, grant_id) == "CONSUMED"
    assert refund_count(module_engine, tenant.tenant_id) == 1
    assert_valid_chain(module_engine, tenant, action.id, ActionState.SUCCEEDED)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I8: revoking a credential blocks new calls, not existing authorizations ---------------


def test_i8_a_revoked_key_is_401_and_a_pending_request_keeps_its_state(
    module_engine: Engine,
    module_database_url: str,
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    tenant = _tenant(module_engine)
    with module_engine.begin() as connection:
        issued = issue_key(connection, tenant.slug, PrincipalType.AGENT, tenant.agent.name)
    key = issued.key.value
    created = _post(client, key, refund_body(tenant.order_id, APPROVAL_AMOUNT))
    assert (created.status_code, created.json()["state"]) == (201, "PENDING_APPROVAL")
    request_id = uuid.UUID(created.json()["id"])
    capsys.readouterr()

    # The operator CLI, pointed at this module's database (as test_auth.py does).
    monkeypatch.setenv("AGENTGUARD_ADMIN_DATABASE_URL", module_database_url)
    assert keys_cli.main(["revoke", "--prefix", issued.key.prefix]) == 0
    err = capsys.readouterr().err
    assert keys_cli.REVOKE_HINT in err.splitlines()

    assert client.get("/v1/whoami", headers=bearer(key)).status_code == 401
    again = _post(client, key, refund_body(tenant.order_id, ALLOW_AMOUNT))
    assert again.status_code == 401
    assert state(module_engine, request_id) is ActionState.PENDING_APPROVAL
    assert approval_of(module_engine, request_id)[1] == "PENDING"
    count = scalar(
        module_engine,
        "SELECT count(*) FROM action_requests WHERE tenant_id = :t",
        t=tenant.tenant_id,
    )
    assert count == 1  # the 401 call created nothing
    assert_valid_chain(module_engine, tenant, request_id, ActionState.PENDING_APPROVAL)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)
