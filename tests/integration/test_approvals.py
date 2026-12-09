"""Integration: human approvals, T2, approval-aware T3/T4 (TASK-009).

The code under test connects as the real logins: the gateway app, T1, T2 and T3 as
`gateway_app`, T4 as `executor_app` (in-process executor). The superuser
(`module_engine`) only sets up isolated tenants and reviewers, issues keys, tampers with
rows on purpose and reads results. Each test gets its own tenant (`make_tenant`), so
committed refunds, approvals and revocations never leak into other tests.

Amounts follow the demo policy: <= 5000 allow, 5001-20000 require_approval, above deny.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import dataclasses
import json
import threading
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import DBAPIError

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.cli.keys import issue_key
from agentguard.config import Settings
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus, ReviewReason, Verdict
from agentguard.domain.canonical import canonical_text
from agentguard.domain.execution import ReasonCode
from agentguard.executor.service import EngineExecutionStore, ExecutionOutcome
from agentguard.main import create_app
from agentguard.persistence.actions import submit_action
from agentguard.persistence.approvals import (
    EngineApprovalStore,
    ReviewOutcome,
    review_approval,
)
from agentguard.persistence.grants import EngineGrantStore, GrantIssued
from agentguard.persistence.locks import lock_policy_exclusive
from agentguard.seed import apply_seed, seed_id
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
    make_reviewer,
    make_tenant,
    refund_call,
)

pytestmark = pytest.mark.integration

APPROVAL_AMOUNT = 6_000  # require_approval under the demo policy

_DISABLE_APPROVAL_GUARD = "ALTER TABLE approvals DISABLE TRIGGER trg_approvals_guard"
_ENABLE_APPROVAL_GUARD = "ALTER TABLE approvals ENABLE TRIGGER trg_approvals_guard"
# Move a deadline into the past; created_at moves too (CHECK expires_at > created_at).
_EXPIRE_APPROVAL = (
    "UPDATE approvals SET created_at = clock_timestamp() - interval '10 minutes', "
    "expires_at = clock_timestamp() - interval '1 second' WHERE id = :approval_id"
)


# --- fixtures and helpers -----------------------------------------------------------------


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=12_000)


@pytest.fixture
def reviewer(module_engine: Engine, tenant: Tenant) -> Principal:
    return make_reviewer(module_engine, tenant, "reviewer-1")


@pytest.fixture
def api(gateway_engine: Engine, executor_engine: Engine) -> Iterator[tuple[TestClient, Any]]:
    executor = InProcessExecutor(executor_engine)
    settings = Settings(database_url=gateway_engine.url.render_as_string(hide_password=False))
    with TestClient(create_app(settings, executor_client=executor)) as client:
        yield client, executor


def _key(admin: Engine, slug: str, principal_type: PrincipalType, name: str) -> str:
    with admin.begin() as connection:
        return issue_key(connection, slug, principal_type, name).key.value


def _agent_key(admin: Engine, tenant: Tenant) -> str:
    return _key(admin, tenant.slug, PrincipalType.AGENT, "agent")


def _reviewer_key(admin: Engine, reviewer: Principal) -> str:
    return _key(admin, reviewer.tenant_slug, PrincipalType.REVIEWER, reviewer.name)


def _auth(key: str, **extra: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}", **extra}


def _submit_via_api(
    client: TestClient,
    agent_key: str,
    tenant: Tenant,
    amount: int = APPROVAL_AMOUNT,
    correlation: uuid.UUID | None = None,
) -> dict[str, Any]:
    headers = _auth(agent_key, **{"Idempotency-Key": f"it-{uuid.uuid4().hex}"})
    if correlation is not None:
        headers["X-Correlation-Id"] = str(correlation)
    response = client.post(
        "/v1/actions",
        json={
            "tool": "refund.create",
            "version": 1,
            "arguments": {
                "order_id": str(tenant.order_id),
                "amount_minor": amount,
                "currency": "EUR",
            },
        },
        headers=headers,
    )
    assert response.status_code == 201, response.content
    body: dict[str, Any] = response.json()
    assert body["state"] == "PENDING_APPROVAL"
    return body


def _submit(gateway_engine: Engine, tenant: Tenant, amount: int = APPROVAL_AMOUNT) -> uuid.UUID:
    """T1 as gateway_app; returns the PENDING_APPROVAL request id."""
    with gateway_engine.begin() as connection:
        result = submit_action(
            connection,
            tenant.agent,
            refund_call(tenant.order_id, amount),
            f"it-{uuid.uuid4().hex}",
            uuid.uuid4(),
        )
    assert result.action.state is ActionState.PENDING_APPROVAL
    return result.action.id


def _approval_of(engine: Engine, request_id: uuid.UUID) -> Any:
    return _one(engine, "SELECT * FROM approvals WHERE action_request_id = :r", r=request_id)


def _one(engine: Engine, sql: str, **params: Any) -> Any:
    with engine.connect() as connection:
        return connection.execute(text(sql), params).one()


def _scalar(engine: Engine, sql: str, **params: Any) -> Any:
    with engine.connect() as connection:
        return connection.execute(text(sql), params).scalar_one()


def _state(engine: Engine, request_id: uuid.UUID) -> str:
    value: str = _scalar(engine, "SELECT state FROM action_requests WHERE id = :id", id=request_id)
    return value


def _grants(engine: Engine, request_id: uuid.UUID) -> list[Any]:
    with engine.connect() as connection:
        return list(
            connection.execute(
                text("SELECT * FROM execution_grants WHERE action_request_id = :r"),
                {"r": request_id},
            ).all()
        )


def _refunds(engine: Engine, tenant: Tenant) -> list[Any]:
    with engine.connect() as connection:
        return list(
            connection.execute(
                text("SELECT * FROM refunds WHERE tenant_id = :t"), {"t": tenant.tenant_id}
            ).all()
        )


def _refunded(engine: Engine, tenant: Tenant) -> int:
    value: int = _scalar(
        engine, "SELECT refunded_minor FROM orders WHERE id = :id", id=tenant.order_id
    )
    return value


def _assert_no_effect(admin: Engine, tenant: Tenant) -> None:
    assert _refunds(admin, tenant) == []
    assert _refunded(admin, tenant) == 0


def _events(engine: Engine, request_id: uuid.UUID) -> list[Any]:
    with engine.connect() as connection:
        return list(
            connection.execute(
                text(
                    "SELECT event_type, actor_type, actor_id, correlation_id, payload "
                    "FROM audit_events WHERE payload->>'request_id' = :id ORDER BY id"
                ),
                {"id": str(request_id)},
            ).all()
        )


def _as_admin(admin: Engine, *statements: str, **params: Any) -> None:
    with admin.begin() as connection:
        for statement in statements:
            connection.execute(text(statement), params)


def _sibling_order(admin: Engine, tenant: Tenant) -> Tenant:
    """The tenant with a fresh order of the same customer, total and currency (TASK-017:
    refunds on one order count together, so independent approvals need their own)."""
    order_id = uuid.uuid4()
    _as_admin(
        admin,
        "INSERT INTO orders (id, tenant_id, customer_id, total_minor, currency) "
        "SELECT :new_id, tenant_id, customer_id, total_minor, currency FROM orders "
        "WHERE tenant_id = :tenant_id AND id = :order_id",
        new_id=order_id,
        tenant_id=tenant.tenant_id,
        order_id=tenant.order_id,
    )
    return dataclasses.replace(tenant, order_id=order_id)


def _expire_approval(admin: Engine, approval_id: uuid.UUID) -> None:
    _as_admin(
        admin,
        _DISABLE_APPROVAL_GUARD,
        _EXPIRE_APPROVAL,
        _ENABLE_APPROVAL_GUARD,
        approval_id=approval_id,
    )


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


def _review(
    gateway_engine: Engine, reviewer: Principal, approval_id: uuid.UUID, verdict: Verdict
) -> ReviewOutcome | None:
    return EngineApprovalStore(gateway_engine).review(reviewer, approval_id, verdict, uuid.uuid4())


def _t4(executor_engine: Engine, grant_id: uuid.UUID) -> ExecutionOutcome:
    return EngineExecutionStore(executor_engine).execute(grant_id)


def _approved_with_grant(
    gateway_engine: Engine, tenant: Tenant, reviewer: Principal, amount: int = APPROVAL_AMOUNT
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """T1 -> T2 approve -> T3; returns (request id, approval id, grant id)."""
    request_id = _submit(gateway_engine, tenant, amount)
    approval_id = _approval_of(gateway_engine, request_id).id
    outcome = _review(gateway_engine, reviewer, approval_id, Verdict.APPROVE)
    assert outcome is not None and outcome.reason is ReviewReason.APPROVED
    issued = EngineGrantStore(gateway_engine).issue(tenant.tenant_id, request_id)
    assert isinstance(issued, GrantIssued), issued
    return request_id, approval_id, issued.grant_id


# --- T1: the approval is created with the request -----------------------------------------


def test_require_approval_creates_a_pending_approval_in_the_same_transaction(
    module_engine: Engine, tenant: Tenant, api: tuple[TestClient, InProcessExecutor]
) -> None:
    client, executor = api
    correlation = uuid.uuid4()

    body = _submit_via_api(
        client, _agent_key(module_engine, tenant), tenant, correlation=correlation
    )

    request_id = uuid.UUID(body["id"])
    approval = _approval_of(module_engine, request_id)
    assert (approval.tenant_id, approval.status) == (tenant.tenant_id, "PENDING")
    assert (approval.reviewer_id, approval.decided_at) == (None, None)
    assert (approval.expires_at - approval.created_at).total_seconds() == 900
    # Same transaction: both rows carry the inserting transaction's id.
    request_xmin = _scalar(
        module_engine, "SELECT xmin::text FROM action_requests WHERE id = :id", id=request_id
    )
    approval_xmin = _scalar(
        module_engine, "SELECT xmin::text FROM approvals WHERE id = :id", id=approval.id
    )
    assert request_xmin == approval_xmin
    events = _events(module_engine, request_id)
    assert [(e.event_type, e.actor_type) for e in events] == [
        ("action.requested", "agent"),
        ("action.approval_requested", "service"),
    ]
    assert {e.correlation_id for e in events} == {correlation}
    assert events[1].payload["approval_id"] == str(approval.id)
    assert executor.calls == []
    assert _grants(module_engine, request_id) == []


def test_allow_and_deny_get_no_approval(gateway_engine: Engine, tenant: Tenant) -> None:
    with gateway_engine.begin() as connection:
        ids = [
            submit_action(
                connection,
                tenant.agent,
                refund_call(tenant.order_id, amount),
                f"it-{uuid.uuid4().hex}",
                uuid.uuid4(),
            ).action.id
            for amount in (100, 30_000)
        ]
    count = _scalar(
        gateway_engine,
        "SELECT count(*) FROM approvals WHERE action_request_id = ANY(:ids)",
        ids=ids,
    )
    assert count == 0


def test_t1_rolls_back_the_request_if_its_approval_cannot_be_inserted(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant
) -> None:
    key = f"it-{uuid.uuid4().hex}"
    # TTL 0 violates ck_approvals_expiry_order (the bounds normally come from Settings).
    with pytest.raises(DBAPIError) as excinfo, gateway_engine.begin() as connection:
        submit_action(
            connection,
            tenant.agent,
            refund_call(tenant.order_id, APPROVAL_AMOUNT),
            key,
            uuid.uuid4(),
            approval_ttl_seconds=0,
        )
    assert getattr(excinfo.value.orig, "sqlstate", None) == CHECK_VIOLATION
    rows = _scalar(
        module_engine,
        "SELECT count(*) FROM action_requests WHERE tenant_id = :t AND idempotency_key = :k",
        t=tenant.tenant_id,
        k=key,
    )
    assert rows == 0
    assert (
        _scalar(
            module_engine,
            "SELECT count(*) FROM audit_events WHERE tenant_id = :t",
            t=tenant.tenant_id,
        )
        == 0
    )


def test_an_approval_cannot_exist_without_its_request(
    module_engine: Engine, tenant: Tenant
) -> None:
    _expect_sqlstate(
        module_engine,
        "INSERT INTO approvals (tenant_id, action_request_id, status, expires_at) "
        "VALUES (:t, gen_random_uuid(), 'PENDING', clock_timestamp() + interval '1 hour')",
        FOREIGN_KEY_VIOLATION,
        "fk_approvals_request",
        t=tenant.tenant_id,
    )


# --- T2 approve -> T3 -> T4 ---------------------------------------------------------------


def test_approve_executes_once_with_one_correlated_audit_chain(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
) -> None:
    client, executor = api
    agent_key = _agent_key(module_engine, tenant)
    reviewer_key = _reviewer_key(module_engine, reviewer)
    body = _submit_via_api(client, agent_key, tenant)
    request_id = uuid.UUID(body["id"])
    approval_id = _approval_of(module_engine, request_id).id
    review_correlation = uuid.uuid4()

    response = client.post(
        f"/v1/approvals/{approval_id}/approve",
        headers=_auth(reviewer_key, **{"X-Correlation-Id": str(review_correlation)}),
    )

    assert response.status_code == 200, response.content
    assert response.json() == {
        "approval_id": str(approval_id),
        "approval_status": "APPROVED",
        "request_id": str(request_id),
        "state": "SUCCEEDED",
        "reason_code": "EXECUTED",
    }
    [refund] = _refunds(module_engine, tenant)
    assert (refund.action_request_id, refund.amount_minor) == (request_id, APPROVAL_AMOUNT)
    assert _refunded(module_engine, tenant) == APPROVAL_AMOUNT
    approval = _approval_of(module_engine, request_id)
    assert (approval.status, approval.reviewer_id) == ("APPROVED", reviewer.principal_id)
    assert approval.created_at <= approval.decided_at < approval.expires_at
    [grant] = _grants(module_engine, request_id)
    assert [grant.id] == executor.calls
    assert grant.status == "CONSUMED"
    assert grant.expires_at <= approval.expires_at
    events = _events(module_engine, request_id)
    assert [(e.event_type, e.actor_type, e.actor_id) for e in events] == [
        ("action.requested", "agent", str(tenant.agent.principal_id)),
        ("action.approval_requested", "service", "gateway"),
        ("action.approved", "reviewer", str(reviewer.principal_id)),
        ("action.grant_issued", "service", "gateway"),
        ("action.executed", "service", "executor"),
    ]
    assert {e.correlation_id for e in events} == {uuid.UUID(body["correlation_id"])}
    approved = events[2].payload
    assert approved["reviewer_id"] == str(reviewer.principal_id)
    assert approved["reviewer_correlation_id"] == str(review_correlation)
    argument_keys = {"arguments", "amount_minor", "currency", "order_id"}
    assert all(argument_keys.isdisjoint(e.payload) for e in events)  # no argument values

    # The agent sees the final state; a second decision is a conflict and changes nothing.
    seen = client.get(f"/v1/actions/{request_id}", headers=_auth(agent_key))
    assert seen.json()["state"] == "SUCCEEDED"
    for verb in ("approve", "reject"):
        again = client.post(f"/v1/approvals/{approval_id}/{verb}", headers=_auth(reviewer_key))
        assert again.status_code == 409
        assert (again.json()["code"], again.json()["approval_status"], again.json()["state"]) == (
            "APPROVAL_NOT_PENDING",
            "APPROVED",
            "SUCCEEDED",
        )
    assert len(_refunds(module_engine, tenant)) == 1
    assert len(executor.calls) == 1


def test_reject_has_no_effect_and_is_final(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
) -> None:
    client, executor = api
    reviewer_key = _reviewer_key(module_engine, reviewer)
    body = _submit_via_api(client, _agent_key(module_engine, tenant), tenant)
    request_id = uuid.UUID(body["id"])
    approval_id = _approval_of(module_engine, request_id).id

    response = client.post(f"/v1/approvals/{approval_id}/reject", headers=_auth(reviewer_key))

    assert response.status_code == 200
    assert response.json()["state"] == "REJECTED"
    approval = _approval_of(module_engine, request_id)
    assert (approval.status, approval.reviewer_id) == ("REJECTED", reviewer.principal_id)
    assert approval.decided_at is not None
    assert _state(module_engine, request_id) == "REJECTED"
    assert _grants(module_engine, request_id) == []
    assert executor.calls == []
    _assert_no_effect(module_engine, tenant)
    last = _events(module_engine, request_id)[-1]
    assert (last.event_type, last.actor_type) == ("action.rejected", "reviewer")
    assert last.correlation_id == uuid.UUID(body["correlation_id"])

    for verb in ("approve", "reject"):
        again = client.post(f"/v1/approvals/{approval_id}/{verb}", headers=_auth(reviewer_key))
        assert again.status_code == 409
        assert again.json()["approval_status"] == "REJECTED"
    assert _grants(module_engine, request_id) == []
    _assert_no_effect(module_engine, tenant)


def test_ten_concurrent_approvals_execute_exactly_once(
    module_engine: Engine, tenant: Tenant, api: tuple[TestClient, InProcessExecutor]
) -> None:
    client, executor = api
    reviewers = [make_reviewer(module_engine, tenant, f"reviewer-{n}") for n in range(2)]
    keys = [_reviewer_key(module_engine, r) for r in reviewers]
    body = _submit_via_api(client, _agent_key(module_engine, tenant), tenant)
    request_id = uuid.UUID(body["id"])
    approval_id = _approval_of(module_engine, request_id).id
    barrier = threading.Barrier(10)

    def approve(n: int) -> Any:
        barrier.wait(timeout=30)
        return client.post(f"/v1/approvals/{approval_id}/approve", headers=_auth(keys[n % 2]))

    with ThreadPoolExecutor(max_workers=10) as pool:
        responses = list(pool.map(approve, range(10)))

    assert sorted(r.status_code for r in responses) == [200] + [409] * 9
    winner = next(r for r in responses if r.status_code == 200)
    assert winner.json()["state"] == "SUCCEEDED"
    assert {r.json()["code"] for r in responses if r.status_code == 409} == {"APPROVAL_NOT_PENDING"}
    assert len(_grants(module_engine, request_id)) == 1
    assert len(executor.calls) == 1
    assert len(_refunds(module_engine, tenant)) == 1
    assert _refunded(module_engine, tenant) == APPROVAL_AMOUNT
    assert _approval_of(module_engine, request_id).status == "APPROVED"
    approvals = [e for e in _events(module_engine, request_id) if e.event_type == "action.approved"]
    assert len(approvals) == 1


def test_approve_and_reject_racing_leave_one_consistent_winner(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant, reviewer: Principal
) -> None:
    request_id = _submit(gateway_engine, tenant)
    approval_id = _approval_of(module_engine, request_id).id
    verdicts = [Verdict.APPROVE, Verdict.REJECT] * 5

    outcomes = _race(
        gateway_engine.url.render_as_string(hide_password=False),
        len(verdicts),
        lambda connection, n: review_approval(
            connection, reviewer, approval_id, verdicts[n], uuid.uuid4()
        ),
    )

    assert all(o is not None for o in outcomes)
    reasons = [o.reason for o in outcomes if o is not None]
    decided = [o for o in outcomes if o is not None and o.reason in _DECIDED]
    assert len(decided) == 1
    assert reasons.count(ReviewReason.APPROVAL_NOT_PENDING) == len(verdicts) - 1
    approval = _approval_of(module_engine, request_id)
    expected = {"APPROVED": "AUTHORIZED", "REJECTED": "REJECTED"}
    assert approval.status == decided[0].approval_status.value
    assert _state(module_engine, request_id) == expected[approval.status]
    assert approval.reviewer_id == reviewer.principal_id
    event_types = [e.event_type for e in _events(module_engine, request_id)]
    assert event_types.count("action.approved") + event_types.count("action.rejected") == 1


_DECIDED = (ReviewReason.APPROVED, ReviewReason.REJECTED)


def _race(
    engine_url: str, workers: int, work: Callable[[Any, int], ReviewOutcome | None]
) -> list[ReviewOutcome | None]:
    """Run `work(connection, n)` in `workers` threads, each inside its own open
    transaction, released together by a barrier so the transactions really overlap."""
    engine = create_engine(engine_url, pool_size=workers, max_overflow=0)
    barrier = threading.Barrier(workers)

    def run(n: int) -> ReviewOutcome | None:
        with engine.begin() as connection:
            barrier.wait(timeout=30)
            return work(connection, n)

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(run, range(workers)))
    finally:
        engine.dispose()


# --- deadlines and revocation -------------------------------------------------------------


def test_approve_after_the_deadline_expires_request_and_approval(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
) -> None:
    client, executor = api
    body = _submit_via_api(client, _agent_key(module_engine, tenant), tenant)
    request_id = uuid.UUID(body["id"])
    approval_id = _approval_of(module_engine, request_id).id
    _expire_approval(module_engine, approval_id)

    response = client.post(
        f"/v1/approvals/{approval_id}/approve",
        headers=_auth(_reviewer_key(module_engine, reviewer)),
    )

    assert response.status_code == 409
    assert (response.json()["code"], response.json()["state"]) == ("APPROVAL_EXPIRED", "EXPIRED")
    approval = _approval_of(module_engine, request_id)
    assert (approval.status, approval.reviewer_id, approval.decided_at) == ("EXPIRED", None, None)
    assert _state(module_engine, request_id) == "EXPIRED"
    assert _grants(module_engine, request_id) == []
    assert executor.calls == []
    last = _events(module_engine, request_id)[-1]
    assert last.event_type == "action.approval_expired"
    assert last.correlation_id == uuid.UUID(body["correlation_id"])
    assert last.payload["reviewer_id"] == str(reviewer.principal_id)
    _assert_no_effect(module_engine, tenant)


def test_deadline_passing_between_t3_and_t4_expires_without_effect(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
) -> None:
    request_id, approval_id, grant_id = _approved_with_grant(gateway_engine, tenant, reviewer)
    [grant] = _grants(module_engine, request_id)
    assert grant.expires_at <= _approval_of(module_engine, request_id).expires_at
    _expire_approval(module_engine, approval_id)

    outcome = _t4(executor_engine, grant_id)

    assert (outcome.state, outcome.reason_code) == (
        ActionState.EXPIRED,
        ReasonCode.APPROVAL_EXPIRED,
    )
    assert _state(module_engine, request_id) == "EXPIRED"
    assert _grants(module_engine, request_id)[0].status == "EXPIRED"
    # The executor never changes approvals: APPROVED with a past deadline.
    approval = _approval_of(module_engine, request_id)
    assert approval.status == "APPROVED"
    assert _scalar(module_engine, "SELECT :e < clock_timestamp()", e=approval.expires_at)
    last = _events(module_engine, request_id)[-1]
    assert (last.event_type, last.payload["reason_code"]) == ("action.expired", "APPROVAL_EXPIRED")
    _assert_no_effect(module_engine, tenant)


def test_deadline_passing_before_t3_issues_no_grant(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant, reviewer: Principal
) -> None:
    request_id = _submit(gateway_engine, tenant)
    approval_id = _approval_of(module_engine, request_id).id
    assert _review(gateway_engine, reviewer, approval_id, Verdict.APPROVE) is not None
    _expire_approval(module_engine, approval_id)

    issued = EngineGrantStore(gateway_engine).issue(tenant.tenant_id, request_id)

    assert not isinstance(issued, GrantIssued)
    assert (issued.state, issued.reason_code) == (ActionState.EXPIRED, "APPROVAL_NOT_VALID")
    assert _grants(module_engine, request_id) == []
    assert _approval_of(module_engine, request_id).status == "APPROVED"


def test_policy_revoked_before_approve_revokes_without_a_grant(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
) -> None:
    client, executor = api
    body = _submit_via_api(client, _agent_key(module_engine, tenant), tenant)
    request_id = uuid.UUID(body["id"])
    approval_id = _approval_of(module_engine, request_id).id
    _revoke_policy(module_engine, tenant)

    response = client.post(
        f"/v1/approvals/{approval_id}/approve",
        headers=_auth(_reviewer_key(module_engine, reviewer)),
    )

    assert response.status_code == 409
    assert (response.json()["code"], response.json()["approval_status"]) == (
        "POLICY_REVOKED",
        "REVOKED",
    )
    assert _state(module_engine, request_id) == "REVOKED"
    assert _approval_of(module_engine, request_id).status == "REVOKED"
    assert _grants(module_engine, request_id) == []
    assert executor.calls == []
    assert _events(module_engine, request_id)[-1].event_type == "action.revoked"
    _assert_no_effect(module_engine, tenant)


def test_approved_amount_beyond_the_balance_at_execution_fails_without_effect(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
) -> None:
    # Each 8000 needs approval and fits alone; together they exceed the 12000 total.
    client, _executor = api
    agent_key = _agent_key(module_engine, tenant)
    reviewer_key = _reviewer_key(module_engine, reviewer)
    first, second = (_submit_via_api(client, agent_key, tenant, 8_000) for _ in range(2))
    approvals = [_approval_of(module_engine, uuid.UUID(b["id"])).id for b in (first, second)]

    results = [
        client.post(f"/v1/approvals/{a}/approve", headers=_auth(reviewer_key)).json()
        for a in approvals
    ]

    assert [(r["state"], r["reason_code"]) for r in results] == [
        ("SUCCEEDED", "EXECUTED"),
        ("FAILED", "INSUFFICIENT_REFUNDABLE_BALANCE"),
    ]
    assert _refunded(module_engine, tenant) == 8_000
    assert len(_refunds(module_engine, tenant)) == 1
    assert _grants(module_engine, uuid.UUID(second["id"]))[0].status == "EXPIRED"


# --- who may see and decide ---------------------------------------------------------------


def test_reviewers_outside_the_tenant_or_tool_get_the_same_404(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
) -> None:
    client, executor = api
    body = _submit_via_api(client, _agent_key(module_engine, tenant), tenant)
    approval_id = _approval_of(module_engine, uuid.UUID(body["id"])).id
    other_tenant = make_tenant(module_engine)
    foreign = make_reviewer(module_engine, other_tenant, "foreign-reviewer")
    unpermitted = make_reviewer(module_engine, tenant, "reads-only", tools=("orders.read",))
    own_key = _reviewer_key(module_engine, reviewer)
    reference = client.get(f"/v1/approvals/{uuid.uuid4()}", headers=_auth(own_key))
    assert reference.status_code == 404

    for outsider in (foreign, unpermitted):
        key = _reviewer_key(module_engine, outsider)
        for method, path in (
            ("GET", f"/v1/approvals/{approval_id}"),
            ("POST", f"/v1/approvals/{approval_id}/approve"),
            ("POST", f"/v1/approvals/{approval_id}/reject"),
        ):
            response = client.request(method, path, headers=_auth(key))
            assert response.status_code == 404, (outsider.name, path)
            assert response.content == reference.content
        listed = client.get("/v1/approvals", headers=_auth(key)).json()
        assert approval_id not in {uuid.UUID(i["id"]) for i in listed["items"]}

    assert _approval_of(module_engine, uuid.UUID(body["id"])).status == "PENDING"
    assert executor.calls == []
    assert client.get(f"/v1/approvals/{approval_id}", headers=_auth(own_key)).status_code == 200


def test_agent_keys_are_forbidden_and_missing_keys_unauthorized(
    module_engine: Engine, tenant: Tenant, api: tuple[TestClient, InProcessExecutor]
) -> None:
    client, _executor = api
    agent_key = _agent_key(module_engine, tenant)
    body = _submit_via_api(client, agent_key, tenant)
    approval_id = _approval_of(module_engine, uuid.UUID(body["id"])).id
    routes = [
        ("GET", "/v1/approvals"),
        ("GET", f"/v1/approvals/{approval_id}"),
        ("POST", f"/v1/approvals/{approval_id}/approve"),
        ("POST", f"/v1/approvals/{approval_id}/reject"),
    ]

    for method, path in routes:
        assert client.request(method, path, headers=_auth(agent_key)).status_code == 403
        assert client.request(method, path).status_code == 401

    assert _approval_of(module_engine, uuid.UUID(body["id"])).status == "PENDING"


def test_disabled_reviewer_is_unauthorized(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
) -> None:
    client, _executor = api
    key = _reviewer_key(module_engine, reviewer)
    _as_admin(
        module_engine,
        "UPDATE reviewer_principals SET status = 'disabled' WHERE id = :id",
        id=reviewer.principal_id,
    )

    assert client.get("/v1/approvals", headers=_auth(key)).status_code == 401


def test_list_shows_own_tenant_permitted_unexpired_pending_and_paginates(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
) -> None:
    client, _executor = api
    agent_key = _agent_key(module_engine, tenant)
    # TASK-017: one order per request; five 6 000 refunds on one order would reach the
    # deny band (cumulative 24 000) at the fourth.
    orders = [tenant] + [_sibling_order(module_engine, tenant) for _ in range(4)]
    submitted = [uuid.UUID(_submit_via_api(client, agent_key, o)["id"]) for o in orders]
    approval_ids = [_approval_of(module_engine, r).id for r in submitted]
    _expire_approval(module_engine, approval_ids[2])  # PENDING past its deadline: hidden
    other = make_tenant(module_engine, total_minor=12_000)
    _submit_via_api(client, _agent_key(module_engine, other), other)  # other tenant: hidden
    key = _reviewer_key(module_engine, reviewer)

    seen: list[str] = []
    after: str | None = None
    pages = 0
    while True:
        params = {"limit": "2"} | ({"after": after} if after else {})
        response = client.get("/v1/approvals", params=params, headers=_auth(key))
        assert response.status_code == 200
        page = response.json()
        pages += 1
        seen.extend(item["id"] for item in page["items"])
        assert all(item["status"] == "PENDING" for item in page["items"])
        after = page["next_cursor"]
        if after is None:
            break

    expected = [str(a) for i, a in enumerate(approval_ids) if i != 2]
    assert seen == expected  # oldest first, no duplicates, nothing missing
    assert pages == 2

    expired_list = client.get("/v1/approvals", params={"status": "EXPIRED"}, headers=_auth(key))
    assert expired_list.json()["items"] == []  # still PENDING in the table until touched
    # An agent still sees PENDING_APPROVAL until something touches the request (T-011).
    seen_by_agent = client.get(f"/v1/actions/{submitted[2]}", headers=_auth(agent_key))
    assert seen_by_agent.json()["state"] == "PENDING_APPROVAL"


def test_detail_arguments_are_the_stored_canonical_arguments(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
) -> None:
    client, _executor = api
    body = _submit_via_api(client, _agent_key(module_engine, tenant), tenant)
    request_id = uuid.UUID(body["id"])
    approval = _approval_of(module_engine, request_id)
    stored = _scalar(
        module_engine, "SELECT args_canonical FROM action_requests WHERE id = :id", id=request_id
    )

    detail = client.get(
        f"/v1/approvals/{approval.id}", headers=_auth(_reviewer_key(module_engine, reviewer))
    ).json()

    assert canonical_text(detail["request"]["arguments"]) == stored
    assert detail["request"]["arguments"] == json.loads(stored)
    assert (detail["id"], detail["status"]) == (str(approval.id), "PENDING")
    assert detail["request"]["id"] == str(request_id)
    assert detail["request"]["decision"]["reason_code"] == "REFUND_NEEDS_APPROVAL"
    assert detail["request"]["agent"] == {"id": str(tenant.agent.principal_id), "name": "agent"}


# --- tampering: the executor re-checks the approval ---------------------------------------


@pytest.mark.parametrize(
    "tamper",
    [
        ("DELETE FROM approvals WHERE id = :approval_id",),
        (
            _DISABLE_APPROVAL_GUARD,
            "UPDATE approvals SET status = 'PENDING', reviewer_id = NULL, decided_at = NULL "
            "WHERE id = :approval_id",
            _ENABLE_APPROVAL_GUARD,
        ),
        (
            _DISABLE_APPROVAL_GUARD,
            "UPDATE approvals SET status = 'REJECTED' WHERE id = :approval_id",
            _ENABLE_APPROVAL_GUARD,
        ),
        ("UPDATE approvals SET status = 'REVOKED' WHERE id = :approval_id",),
    ],
    ids=["deleted", "back-to-pending", "rejected", "revoked-without-lock"],
)
def test_executor_fails_closed_when_the_approval_is_missing_or_altered(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    tamper: tuple[str, ...],
) -> None:
    request_id, approval_id, grant_id = _approved_with_grant(gateway_engine, tenant, reviewer)
    _as_admin(module_engine, *tamper, approval_id=approval_id)

    outcome = _t4(executor_engine, grant_id)

    assert (outcome.state, outcome.reason_code) == (
        ActionState.FAILED,
        ReasonCode.APPROVAL_INTEGRITY_ERROR,
    )
    assert _state(module_engine, request_id) == "FAILED"
    assert _grants(module_engine, request_id)[0].status == "EXPIRED"
    assert _events(module_engine, request_id)[-1].event_type == "action.integrity_error"
    _assert_no_effect(module_engine, tenant)


# --- privileges as the real logins --------------------------------------------------------


def _expect_denied(engine: Engine, sql: str, **params: Any) -> None:
    with engine.connect() as connection, pytest.raises(DBAPIError) as excinfo:
        connection.execute(text(sql), params)
    assert getattr(excinfo.value.orig, "sqlstate", None) == INSUFFICIENT_PRIVILEGE


def test_executor_login_cannot_update_approvals(
    gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    request_id = _submit(gateway_engine, tenant)
    for sql in (
        "UPDATE approvals SET status = 'APPROVED' WHERE action_request_id = :r",
        "UPDATE approvals SET expires_at = clock_timestamp() WHERE action_request_id = :r",
        "DELETE FROM approvals WHERE action_request_id = :r",
    ):
        _expect_denied(executor_engine, sql, r=request_id)
    assert (
        _scalar(
            executor_engine,
            "SELECT status FROM approvals WHERE action_request_id = :r",
            r=request_id,
        )
        == "PENDING"
    )


def test_gateway_login_cannot_delete_approvals_or_change_their_content(
    gateway_engine: Engine, tenant: Tenant
) -> None:
    request_id = _submit(gateway_engine, tenant)
    for sql in (
        "DELETE FROM approvals WHERE action_request_id = :r",
        "UPDATE approvals SET expires_at = expires_at + interval '1 day' "
        "WHERE action_request_id = :r",
        "UPDATE approvals SET action_request_id = gen_random_uuid() WHERE action_request_id = :r",
        "UPDATE approvals SET created_at = clock_timestamp() WHERE action_request_id = :r",
    ):
        _expect_denied(gateway_engine, sql, r=request_id)


# --- schema: constraints and the guard trigger (as the owner) -----------------------------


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
        ("UPDATE approvals SET status = 'PENDING' WHERE id = :a", "approvals_status_transition"),
        ("UPDATE approvals SET status = 'EXPIRED' WHERE id = :a", "approvals_status_transition"),
        (
            "UPDATE approvals SET status = 'REJECTED' WHERE id = :a",
            "approvals_status_transition",
        ),
        (
            "UPDATE approvals SET expires_at = expires_at + interval '1 day' WHERE id = :a",
            "approvals_immutable",
        ),
        (
            "UPDATE approvals SET reviewer_id = :other_reviewer WHERE id = :a",
            "approvals_immutable",
        ),
        (
            "UPDATE approvals SET decided_at = clock_timestamp() WHERE id = :a",
            "approvals_immutable",
        ),
    ],
    ids=[
        "re-arm",
        "approved-to-expired",
        "approved-to-rejected",
        "extend",
        "change-reviewer",
        "change-decided_at",
    ],
)
def test_approved_approval_cannot_change_even_for_the_owner(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    sql: str,
    constraint: str,
) -> None:
    request_id = _submit(gateway_engine, tenant)
    approval_id = _approval_of(module_engine, request_id).id
    assert _review(gateway_engine, reviewer, approval_id, Verdict.APPROVE) is not None
    other = make_reviewer(module_engine, tenant, "reviewer-other")

    _expect_sqlstate(
        module_engine,
        sql,
        CHECK_VIOLATION,
        constraint,
        a=approval_id,
        other_reviewer=other.principal_id,
    )


def test_approved_can_only_be_revoked_and_revoked_keeps_the_decision(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant, reviewer: Principal
) -> None:
    request_id = _submit(gateway_engine, tenant)
    approval_id = _approval_of(module_engine, request_id).id
    assert _review(gateway_engine, reviewer, approval_id, Verdict.APPROVE) is not None

    _as_admin(module_engine, "UPDATE approvals SET status = 'REVOKED' WHERE id = :a", a=approval_id)

    approval = _approval_of(module_engine, request_id)
    assert (approval.status, approval.reviewer_id) == ("REVOKED", reviewer.principal_id)
    _expect_sqlstate(
        module_engine,
        "UPDATE approvals SET status = 'APPROVED' WHERE id = :a",
        CHECK_VIOLATION,
        "approvals_status_transition",
        a=approval_id,
    )


@pytest.mark.parametrize(
    ("sql", "sqlstate", "constraint"),
    [
        (
            "UPDATE approvals SET status = 'APPROVED' WHERE id = :a",
            CHECK_VIOLATION,
            "ck_approvals_decision_status",
        ),
        (
            "UPDATE approvals SET status = 'EXPIRED', reviewer_id = :reviewer, "
            "decided_at = clock_timestamp() WHERE id = :a",
            CHECK_VIOLATION,
            "approvals_immutable",
        ),
        (
            "UPDATE approvals SET status = 'APPROVED', reviewer_id = :reviewer WHERE id = :a",
            CHECK_VIOLATION,
            "ck_approvals_decision_pair",
        ),
        (
            "UPDATE approvals SET status = 'APPROVED', reviewer_id = :foreign_reviewer, "
            "decided_at = clock_timestamp() WHERE id = :a",
            FOREIGN_KEY_VIOLATION,
            "fk_approvals_reviewer",
        ),
    ],
    ids=["approved-without-reviewer", "expired-with-reviewer", "half-decision", "cross-tenant"],
)
def test_decision_columns_are_consistent(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    sql: str,
    sqlstate: str,
    constraint: str,
) -> None:
    request_id = _submit(gateway_engine, tenant)
    approval_id = _approval_of(module_engine, request_id).id
    foreign = make_reviewer(module_engine, make_tenant(module_engine), "foreign")

    _expect_sqlstate(
        module_engine,
        sql,
        sqlstate,
        constraint,
        a=approval_id,
        reviewer=reviewer.principal_id,
        foreign_reviewer=foreign.principal_id,
    )


_APPROVAL_INSERT = (
    "INSERT INTO approvals (tenant_id, action_request_id, status, created_at, expires_at) "
    "VALUES (:t, :r, {status}, clock_timestamp(), {expires})"
)


@pytest.mark.parametrize(
    ("overrides", "amount", "sqlstate", "constraint"),
    [
        ({}, APPROVAL_AMOUNT, UNIQUE_VIOLATION, "uq_approvals_action_request_id"),
        ({}, 100, CHECK_VIOLATION, "approvals_request_effect"),
        ({"status": "'APPROVED'"}, 100, CHECK_VIOLATION, "approvals_initial_status"),
        ({"status": "'BOGUS'"}, APPROVAL_AMOUNT, CHECK_VIOLATION, None),
        (
            {"expires": "clock_timestamp() - interval '1 second'"},
            APPROVAL_AMOUNT,
            CHECK_VIOLATION,
            "ck_approvals_expiry_order",
        ),
    ],
    ids=["second-approval", "allow-request", "initial-status", "status-value", "expiry-order"],
)
def test_approval_insert_constraints(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    overrides: dict[str, str],
    amount: int,
    sqlstate: str,
    constraint: str | None,
) -> None:
    with gateway_engine.begin() as connection:
        request_id = submit_action(
            connection,
            tenant.agent,
            refund_call(tenant.order_id, amount),
            f"it-{uuid.uuid4().hex}",
            uuid.uuid4(),
        ).action.id
    values = {"status": "'PENDING'", "expires": "clock_timestamp() + interval '1 hour'"}
    # Only the fixed SQL fragments above are formatted in; values are bound.
    sql = _APPROVAL_INSERT.format(**(values | overrides))
    _expect_sqlstate(module_engine, sql, sqlstate, constraint, t=tenant.tenant_id, r=request_id)


# --- migration: backfill and round trip ---------------------------------------------------

_RAW_REQUEST = (
    "INSERT INTO action_requests (id, tenant_id, agent_id, tool_id, tool_version, "
    "args_canonical, args_fingerprint, request_hash, idempotency_key, correlation_id, state, "
    "effect, reason_code) VALUES (:id, :t, :agent, 'refund.create', 1, '{}', repeat('0', 64), "
    "repeat('0', 64), :key, gen_random_uuid(), :state, :effect, 'PRE_MIGRATION')"
)
# The rows the raw requests reference, in SQL valid at 0006: `apply_seed` targets the head
# schema (it writes `tool_definitions.read_only`, added in 0010). Same ids and names as
# the seed, so the seed run after the upgrade adds the rest and skips these.
_PRE_MIGRATION_ROWS = (
    "INSERT INTO tool_definitions (tool_id, version, args_schema) "
    "VALUES ('refund.create', 1, '{}'::jsonb)",
    "INSERT INTO tenants (id, slug, name) VALUES (:t, 'acme', 'acme')",
    "INSERT INTO agent_principals (id, tenant_id, name, status) "
    "VALUES (:agent, :t, 'support-bot', 'active')",
)


def test_backfill_gives_pre_migration_pending_requests_an_expired_approval(
    fresh_database_url: str,
) -> None:
    engine = create_engine(fresh_database_url)
    pending, allowed = uuid.uuid4(), uuid.uuid4()
    exists = text(
        "SELECT to_regclass('public.approvals') IS NOT NULL, "
        "to_regprocedure('public.approvals_guard()') IS NOT NULL"
    )
    try:
        migrate(fresh_database_url, "0006_execution_grants")
        with engine.begin() as connection:
            ids = {"t": seed_id("acme/tenant"), "agent": seed_id("acme/agent/support-bot")}
            for statement in _PRE_MIGRATION_ROWS:
                connection.execute(text(statement), ids)
            for request_id, state, effect in (
                (pending, "PENDING_APPROVAL", "require_approval"),
                (allowed, "AUTHORIZED", "allow"),
            ):
                connection.execute(
                    text(_RAW_REQUEST),
                    {
                        "id": request_id,
                        "t": seed_id("acme/tenant"),
                        "agent": seed_id("acme/agent/support-bot"),
                        "key": f"pre-{request_id.hex}",
                        "state": state,
                        "effect": effect,
                    },
                )

        migrate(fresh_database_url)
        with engine.begin() as connection:
            apply_seed(connection)  # head schema: reviewer-alice and her tool permissions

        with engine.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT action_request_id, status, reviewer_id, created_at < expires_at "
                    "AS ordered, expires_at <= clock_timestamp() AS expired FROM approvals"
                )
            ).all()
        assert [(r.action_request_id, r.status, r.reviewer_id) for r in rows] == [
            (pending, "PENDING", None)
        ]
        assert rows[0].ordered and rows[0].expired

        # The backfilled approval can never be approved.
        reviewer = Principal(
            seed_id("acme/tenant"),
            "acme",
            PrincipalType.REVIEWER,
            seed_id("acme/reviewer/reviewer-alice"),
            "reviewer-alice",
        )
        with engine.begin() as connection:
            approval_id = connection.execute(
                text("SELECT id FROM approvals WHERE action_request_id = :r"), {"r": pending}
            ).scalar_one()
            outcome = review_approval(
                connection, reviewer, approval_id, Verdict.APPROVE, uuid.uuid4()
            )
        assert outcome is not None
        assert (outcome.reason, outcome.action.state) == (
            ReviewReason.APPROVAL_EXPIRED,
            ActionState.EXPIRED,
        )
        assert outcome.approval_status is ApprovalStatus.EXPIRED

        downgrade(fresh_database_url, "0006_execution_grants")
        with engine.connect() as connection:
            assert tuple(connection.execute(exists).one()) == (False, False)
        migrate(fresh_database_url)
        with engine.connect() as connection:
            assert tuple(connection.execute(exists).one()) == (True, True)
    finally:
        engine.dispose()
