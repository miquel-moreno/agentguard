"""Integration: the fault-injection matrix (TASK-013, docs/FAULT_MATRIX.md). Owner-run.

One test (or parametrized test) per row F1-F15; F7 and F11 are covered by existing
tests named in the matrix. Each injects its fault into the real code path (see
tests/integration/faults.py) and then proves the outcome is fail-closed: the state the
matrix names, no effect, no state change without its audit event. Every test ends with
`assert_global_invariants` (tests/integration/invariants.py):

- at most one refund per request; `refunded_minor` = sum of refunds <= `total_minor`;
- a refund only for SUCCEEDED; no ISSUED grant on a final request;
- CONSUMED <=> SUCCEEDED for effectful tools; never a grant for a read-only tool;
- every request chain of the tenant verifies.

Time only passes where expiry is the subject: grant deadlines are moved into the past
by the superuser (as in the TASK-011/012 tests), and F10 waits for the real 5 s
`lock_timeout`. Everything else is driven by pause points and fakes.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import datetime
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from agentguard.api.actions import get_action_store
from agentguard.auth.principal import Principal
from agentguard.cli import reconcile as reconcile_cli
from agentguard.cli import revoke as revoke_cli
from agentguard.domain.actions import ActionState
from agentguard.domain.execution import ReasonCode
from agentguard.persistence.actions import ActionStore, EngineActionStore
from agentguard.persistence.reconcile import ReconcileOutcome, run_reconciliation
from agentguard.testing import hooks
from agentguard.testing.hooks import Crash
from tests.integration.dbutil import tamper_published_policy
from tests.integration.faults import (
    WRONG_TOKEN,
    ExecutorBridge,
    FailingTransport,
    Failure,
    HoldingRequestLock,
    api_key,
    audit_insert_fails,
    bearer,
    executor_app,
    gateway,
    http_executor,
    read_body,
    refund_body,
    unreachable_engine,
)
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    ALLOW_AMOUNT,
    APPROVAL_AMOUNT,
    OPERATOR,
    approval_of,
    authorized,
    enable_pause_points,
    executing,
    grant_status,
    move_grant_expiry,
    pending_approval,
    policy_status,
    state,
    t4,
)
from tests.integration.services import InProcessExecutor, Tenant, make_reviewer, make_tenant

pytestmark = pytest.mark.integration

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


@pytest.fixture
def agent_key(module_engine: Engine, tenant: Tenant) -> str:
    return api_key(module_engine, tenant.agent)


@pytest.fixture
def executor_http(executor_engine: Engine) -> Iterator[TestClient]:
    with executor_app(executor_engine) as client:
        yield client


# --- observation (superuser) --------------------------------------------------------------


def _scalar(admin: Engine, sql: str, **params: Any) -> Any:
    with admin.connect() as connection:
        return connection.execute(text(sql), params).scalar_one()


def _requests(admin: Engine, tenant: Tenant) -> int:
    count: int = _scalar(
        admin, "SELECT count(*) FROM action_requests WHERE tenant_id = :t", t=tenant.tenant_id
    )
    return count


def _approvals(admin: Engine, tenant: Tenant) -> int:
    count: int = _scalar(
        admin, "SELECT count(*) FROM approvals WHERE tenant_id = :t", t=tenant.tenant_id
    )
    return count


def _tenant_events(admin: Engine, tenant: Tenant) -> list[str]:
    with admin.connect() as connection:
        rows = connection.execute(
            text("SELECT event_type FROM audit_events WHERE tenant_id = :t ORDER BY id"),
            {"t": tenant.tenant_id},
        ).all()
    return [row.event_type for row in rows]


def _events(admin: Engine, request_id: uuid.UUID) -> list[str]:
    with admin.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT event_type FROM audit_events WHERE payload->>'request_id' = :r ORDER BY id"
            ),
            {"r": str(request_id)},
        ).all()
    return [row.event_type for row in rows]


def _grant_of(admin: Engine, request_id: uuid.UUID) -> uuid.UUID | None:
    with admin.connect() as connection:
        grant: uuid.UUID | None = connection.execute(
            text("SELECT id FROM execution_grants WHERE action_request_id = :r"), {"r": request_id}
        ).scalar_one_or_none()
    return grant


def _refunded(admin: Engine, tenant: Tenant) -> int:
    value: int = _scalar(
        admin, "SELECT refunded_minor FROM orders WHERE id = :o", o=tenant.order_id
    )
    return value


def _refunds(admin: Engine, tenant: Tenant) -> int:
    count: int = _scalar(
        admin, "SELECT count(*) FROM refunds WHERE tenant_id = :t", t=tenant.tenant_id
    )
    return count


def _assert_no_effect(admin: Engine, tenant: Tenant) -> None:
    assert _refunds(admin, tenant) == 0
    assert _refunded(admin, tenant) == 0


def _reconcile(admin: Engine, tenant: Tenant) -> list[ReconcileOutcome]:
    outcomes: list[ReconcileOutcome] = []
    summary = run_reconciliation(
        admin,
        tenant_slug=tenant.slug,
        limit=100,
        grace=datetime.timedelta(0),
        dry_run=False,
        emit=outcomes.append,
    )
    assert summary is not None and summary.anomalies == 0
    return outcomes


def _expire_after_reconcile(admin: Engine, tenant: Tenant, request_id: uuid.UUID) -> None:
    """Move the request's grant past its deadline, reconcile: EXPIRED, no effect."""
    grant_id = _grant_of(admin, request_id)
    assert grant_id is not None
    move_grant_expiry(admin, grant_id, -120)
    outcomes = _reconcile(admin, tenant)
    resolved = [o for o in outcomes if o.request_id == request_id]
    assert [(o.to_state, o.reason_code) for o in resolved] == [
        (ActionState.EXPIRED, "RECONCILED_NO_EFFECT")
    ]
    assert state(admin, request_id) is ActionState.EXPIRED
    assert grant_status(admin, grant_id) == "EXPIRED"


def _post(client: TestClient, key: str, body: dict[str, Any], idem: str | None = None) -> Any:
    return client.post(
        "/v1/actions", json=body, headers=bearer(key, **{"Idempotency-Key": idem or _key()})
    )


def _key() -> str:
    return f"f-{uuid.uuid4().hex}"


# --- F1 DB unavailable at T1 ----------------------------------------------------------------


def test_f1_database_unavailable_at_t1_is_503_with_nothing_recorded(
    module_engine: Engine,
    module_database_url: str,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    agent_key: str,
) -> None:
    executor = InProcessExecutor(executor_engine)
    # Setup already wrote `api_credential.issued` (the agent key): compare with a snapshot.
    events_before = _tenant_events(module_engine, tenant)
    # Authentication works (the real credential store); T1's store cannot connect.
    with unreachable_engine(module_database_url) as broken:

        def broken_store() -> ActionStore:
            return EngineActionStore(broken)

        with gateway(gateway_engine, executor, {get_action_store: broken_store}) as client:
            response = _post(client, agent_key, refund_body(tenant.order_id, ALLOW_AMOUNT))

    assert response.status_code == 503
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["code"] == "DATABASE_UNAVAILABLE"
    assert _requests(module_engine, tenant) == 0
    assert _tenant_events(module_engine, tenant) == events_before  # no new event
    assert executor.calls == []
    _assert_no_effect(module_engine, tenant)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F2 crash inside T1 after the insert ----------------------------------------------------


def test_f2_crash_inside_t1_before_commit_persists_nothing(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    agent_key: str,
) -> None:
    crash = Crash()
    idem = _key()
    body = refund_body(tenant.order_id, APPROVAL_AMOUNT)  # request + approval + 2 events
    # Setup already wrote `api_credential.issued` (the agent key): compare with a snapshot.
    events_before = _tenant_events(module_engine, tenant)
    with gateway(gateway_engine, InProcessExecutor(executor_engine)) as client:
        with hooks.installed({hooks.T1_BEFORE_COMMIT: crash}):
            response = _post(client, agent_key, body, idem)
        assert crash.hits == 1
        assert response.status_code == 503
        assert response.json()["code"] == "DATABASE_UNAVAILABLE"
        assert _requests(module_engine, tenant) == 0
        assert _approvals(module_engine, tenant) == 0
        assert _tenant_events(module_engine, tenant) == events_before  # no new event
        # The key was never used: the same submission now succeeds as a new request.
        retry = _post(client, agent_key, body, idem)
    assert (retry.status_code, retry.json()["state"]) == (201, "PENDING_APPROVAL")
    assert _tenant_events(module_engine, tenant) == [
        *events_before,
        "action.requested",
        "action.approval_requested",
    ]
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F3 DB error at T3 ------------------------------------------------------------------------


def test_f3_crash_in_t3_after_approve_leaves_authorized_without_grant_then_reconciled(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    agent_key: str,
) -> None:
    executor = InProcessExecutor(executor_engine)
    reviewer_key = api_key(module_engine, reviewer)
    with gateway(gateway_engine, executor) as client:
        created = _post(client, agent_key, refund_body(tenant.order_id, APPROVAL_AMOUNT))
        request_id = uuid.UUID(created.json()["id"])
        approval_id, _ = approval_of(module_engine, request_id)
        with hooks.installed({hooks.T3_AFTER_LOCKS: Crash()}):
            approved = client.post(
                f"/v1/approvals/{approval_id}/approve", headers=bearer(reviewer_key)
            )

    assert approved.status_code == 200
    assert approved.json() == {
        "approval_id": str(approval_id),
        "approval_status": "APPROVED",
        "request_id": str(request_id),
        "state": "AUTHORIZED",
        "reason_code": "DISPATCH_FAILED",
    }
    assert state(module_engine, request_id) is ActionState.AUTHORIZED
    assert _grant_of(module_engine, request_id) is None
    assert executor.calls == []

    [outcome] = _reconcile(module_engine, tenant)
    assert (outcome.to_state, outcome.reason_code) == (ActionState.EXPIRED, "DISPATCH_ABANDONED")
    assert state(module_engine, request_id) is ActionState.EXPIRED
    assert approval_of(module_engine, request_id)[1] == "APPROVED"  # only REVOKED leaves it
    assert _events(module_engine, request_id) == [
        "action.requested",
        "action.approval_requested",
        "action.approved",
        "action.expired",
    ]
    _assert_no_effect(module_engine, tenant)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_f3_crash_in_t3_after_an_allow_reports_authorized(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    agent_key: str,
) -> None:
    executor = InProcessExecutor(executor_engine)
    with (
        gateway(gateway_engine, executor) as client,
        hooks.installed({hooks.T3_AFTER_LOCKS: Crash()}),
    ):
        response = _post(client, agent_key, refund_body(tenant.order_id, ALLOW_AMOUNT))
    assert (response.status_code, response.json()["state"]) == (201, "AUTHORIZED")
    request_id = uuid.UUID(response.json()["id"])
    assert _grant_of(module_engine, request_id) is None
    assert executor.calls == []
    [outcome] = _reconcile(module_engine, tenant)
    assert (outcome.to_state, outcome.reason_code) == (ActionState.EXPIRED, "DISPATCH_ABANDONED")
    _assert_no_effect(module_engine, tenant)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F4 the gateway dies between T3 and the executor call -----------------------------------


def test_f4_gateway_dies_after_t3_executing_until_reconciled_and_never_executed(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, grant_id = executing(gateway_engine, tenant)  # T1 + T3; no executor call
    assert state(module_engine, action.id) is ActionState.EXECUTING

    assert _reconcile(module_engine, tenant) == []  # the grant is still valid: not a candidate
    assert state(module_engine, action.id) is ActionState.EXECUTING
    _expire_after_reconcile(module_engine, tenant, action.id)

    late = t4(executor_engine, grant_id)  # a late executor call changes nothing
    assert (late.decided, late.reason_code) == (False, ReasonCode.GRANT_NOT_USABLE)
    assert _events(module_engine, action.id) == [
        "action.requested",
        "action.grant_issued",
        "action.expired",
        "action.execution_refused",
    ]
    _assert_no_effect(module_engine, tenant)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F5 executor unreachable, timeout, 5xx, malformed ---------------------------------------


@pytest.mark.parametrize("failure", list(Failure), ids=[f.value for f in Failure])
def test_f5_executor_failures_are_unknown_then_reconciled_without_effect(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    agent_key: str,
    failure: Failure,
) -> None:
    transport = FailingTransport(failure)
    with gateway(gateway_engine, http_executor(transport)) as client:
        response = _post(client, agent_key, refund_body(tenant.order_id, ALLOW_AMOUNT))

    assert (response.status_code, response.json()["state"]) == (201, "UNKNOWN")
    assert transport.calls == 1  # never retried
    request_id = uuid.UUID(response.json()["id"])
    grant_id = _grant_of(module_engine, request_id)
    assert grant_id is not None and grant_status(module_engine, grant_id) == "ISSUED"
    _assert_no_effect(module_engine, tenant)

    _expire_after_reconcile(module_engine, tenant, request_id)
    assert _events(module_engine, request_id) == [
        "action.requested",
        "action.grant_issued",
        "action.outcome_unknown",
        "action.expired",
    ]
    _assert_no_effect(module_engine, tenant)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F6 crash inside T4 after the balance update --------------------------------------------


def test_f6_crash_inside_t4_before_commit_rolls_the_effect_back(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_http: TestClient,
    tenant: Tenant,
    agent_key: str,
) -> None:
    bridge = ExecutorBridge(executor_http)
    crash = Crash()
    with (
        gateway(gateway_engine, http_executor(bridge)) as client,
        hooks.installed({hooks.T4_BEFORE_COMMIT: crash}),
    ):
        response = _post(client, agent_key, refund_body(tenant.order_id, ALLOW_AMOUNT))

    assert crash.hits == 1  # T4 had applied the refund and consumed the grant
    assert bridge.statuses == [503]  # the executor answered 503: rolled back
    assert (response.status_code, response.json()["state"]) == (201, "UNKNOWN")
    request_id = uuid.UUID(response.json()["id"])
    grant_id = _grant_of(module_engine, request_id)
    assert grant_id is not None and grant_status(module_engine, grant_id) == "ISSUED"
    _assert_no_effect(module_engine, tenant)  # no refund row, balance unchanged
    assert _events(module_engine, request_id) == [
        "action.requested",
        "action.grant_issued",
        "action.outcome_unknown",
    ]

    _expire_after_reconcile(module_engine, tenant, request_id)
    _assert_no_effect(module_engine, tenant)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F8 an audit insert fails ---------------------------------------------------------------


def test_f8_audit_failure_in_t4_rolls_back_the_effect(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_http: TestClient,
    tenant: Tenant,
    agent_key: str,
) -> None:
    bridge = ExecutorBridge(executor_http)
    with (
        audit_insert_fails(module_engine, "action.executed"),
        gateway(gateway_engine, http_executor(bridge)) as client,
    ):
        response = _post(client, agent_key, refund_body(tenant.order_id, ALLOW_AMOUNT))

    assert bridge.statuses == [503]
    assert (response.status_code, response.json()["state"]) == (201, "UNKNOWN")
    request_id = uuid.UUID(response.json()["id"])
    grant_id = _grant_of(module_engine, request_id)
    assert grant_id is not None and grant_status(module_engine, grant_id) == "ISSUED"
    _assert_no_effect(module_engine, tenant)  # no effect without its audit event
    assert "action.executed" not in _events(module_engine, request_id)
    _expire_after_reconcile(module_engine, tenant, request_id)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_f8_audit_failure_in_t2_changes_nothing(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
) -> None:
    executor = InProcessExecutor(executor_engine)
    action = pending_approval(gateway_engine, tenant)
    approval_id, _ = approval_of(module_engine, action.id)
    reviewer_key = api_key(module_engine, reviewer)
    with (
        audit_insert_fails(module_engine, "action.approved"),
        gateway(gateway_engine, executor) as client,
    ):
        response = client.post(f"/v1/approvals/{approval_id}/approve", headers=bearer(reviewer_key))

    assert response.status_code == 503
    assert response.json()["code"] == "DATABASE_UNAVAILABLE"
    assert approval_of(module_engine, action.id) == (approval_id, "PENDING")
    assert state(module_engine, action.id) is ActionState.PENDING_APPROVAL
    assert _grant_of(module_engine, action.id) is None
    assert executor.calls == []
    assert _events(module_engine, action.id) == ["action.requested", "action.approval_requested"]
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_f8_audit_failure_in_the_reconciler_changes_nothing(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = authorized(gateway_engine, tenant)  # never dispatched: R5 candidate
    argv = ["run", "--tenant", tenant.slug, "--grace-seconds", "0"]
    with audit_insert_fails(module_engine, "action.expired"):
        code = reconcile_cli.main(argv, engine=module_engine)
    assert code == 1  # database error
    assert state(module_engine, action.id) is ActionState.AUTHORIZED
    assert _events(module_engine, action.id) == ["action.requested"]
    capsys.readouterr()

    assert reconcile_cli.main(argv, engine=module_engine) == 0  # works once audit works
    assert state(module_engine, action.id) is ActionState.EXPIRED
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F9 tampered policy document ------------------------------------------------------------


def test_f9_a_tampered_policy_denies_with_an_integrity_error(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    agent_key: str,
) -> None:
    # Deliberate out-of-protocol corruption: the 0011 lifecycle trigger forbids it, so it
    # is disabled for this one statement inside this admin transaction (TASK-015).
    with module_engine.begin() as connection:
        tamper_published_policy(
            connection,
            "UPDATE policy_versions SET sha256 = repeat('0', 64) WHERE id = :p",
            {"p": tenant.policy_id},
        )
    executor = InProcessExecutor(executor_engine)
    with gateway(gateway_engine, executor) as client:
        response = _post(client, agent_key, refund_body(tenant.order_id, ALLOW_AMOUNT))

    body = response.json()
    assert (response.status_code, body["state"]) == (201, "DENIED")
    assert (body["decision"]["effect"], body["decision"]["reason_code"]) == (
        "deny",
        "POLICY_INTEGRITY_ERROR",
    )
    assert body["decision"]["rule_id"] is None
    assert executor.calls == []
    assert _grant_of(module_engine, uuid.UUID(body["id"])) is None
    assert _events(module_engine, uuid.UUID(body["id"])) == ["action.requested"]
    _assert_no_effect(module_engine, tenant)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F10 lock timeout in T4 -----------------------------------------------------------------


def test_f10_t4_lock_timeout_is_unknown_without_effect_then_reconciled(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_http: TestClient,
    tenant: Tenant,
    agent_key: str,
) -> None:
    bridge = ExecutorBridge(executor_http)
    holding = HoldingRequestLock(http_executor(bridge), module_engine)
    with gateway(gateway_engine, holding) as client:
        # T4 waits for the held request row until executor_app's lock_timeout (5 s).
        response = _post(client, agent_key, refund_body(tenant.order_id, ALLOW_AMOUNT))

    assert bridge.statuses == [503]  # 55P03 inside T4, rolled back
    assert (response.status_code, response.json()["state"]) == (201, "UNKNOWN")
    request_id = uuid.UUID(response.json()["id"])
    grant_id = _grant_of(module_engine, request_id)
    assert grant_id is not None and grant_status(module_engine, grant_id) == "ISSUED"
    _assert_no_effect(module_engine, tenant)
    _expire_after_reconcile(module_engine, tenant, request_id)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F12 crash in a revocation after the sweep ----------------------------------------------


def test_f12_crash_after_the_sweep_leaves_the_policy_and_requests_untouched(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # TASK-017: the allow-band request first; created after the pending 6 000 on the
    # same order, its cumulative amount (7 000) would need approval.
    running, grant_id = executing(gateway_engine, tenant)
    pending = pending_approval(gateway_engine, tenant)
    events_before = _tenant_events(module_engine, tenant)
    argv = [
        "policy",
        "--tenant",
        tenant.slug,
        "--version",
        str(tenant.policy_id),
        "--reason-code",
        "SECURITY_INCIDENT",
        "--operator",
        OPERATOR,
    ]
    crash = Crash()
    with hooks.installed({hooks.REVOKE_AFTER_SWEEP: crash}):
        code = revoke_cli.main(argv, engine=module_engine)

    assert (code, crash.hits) == (1, 1)
    assert policy_status(module_engine, tenant) == "published"
    assert state(module_engine, pending.id) is ActionState.PENDING_APPROVAL
    assert approval_of(module_engine, pending.id)[1] == "PENDING"
    assert state(module_engine, running.id) is ActionState.EXECUTING
    assert grant_status(module_engine, grant_id) == "ISSUED"
    assert _tenant_events(module_engine, tenant) == events_before  # no event at all
    capsys.readouterr()

    assert revoke_cli.main(argv, engine=module_engine) == 0  # nothing half-applied
    assert policy_status(module_engine, tenant) == "revoked"
    assert state(module_engine, pending.id) is ActionState.REVOKED
    assert state(module_engine, running.id) is ActionState.REVOKED
    _assert_no_effect(module_engine, tenant)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F13 crash in the reconciler after its locks --------------------------------------------


def test_f13_crash_in_the_reconciler_rolls_the_candidate_back_exit_1(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = authorized(gateway_engine, tenant)
    argv = ["run", "--tenant", tenant.slug, "--grace-seconds", "0"]
    crash = Crash()
    with hooks.installed({hooks.RECONCILE_AFTER_LOCKS: crash}):
        code = reconcile_cli.main(argv, engine=module_engine)

    assert (code, crash.hits) == (1, 1)
    assert "error:" in capsys.readouterr().err
    assert state(module_engine, action.id) is ActionState.AUTHORIZED
    assert _events(module_engine, action.id) == ["action.requested"]

    assert reconcile_cli.main(argv, engine=module_engine) == 0
    assert state(module_engine, action.id) is ActionState.EXPIRED
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F14 executor token wrong or missing ----------------------------------------------------


@pytest.mark.parametrize("wrong_credential", [True, False], ids=["wrong", "missing"])
def test_f14_a_bad_service_token_is_401_no_change_and_the_gateway_says_unknown(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_http: TestClient,
    tenant: Tenant,
    agent_key: str,
    wrong_credential: bool,
) -> None:
    if wrong_credential:
        bridge = ExecutorBridge(executor_http)
        client_under_test = http_executor(bridge, token=WRONG_TOKEN)
    else:
        bridge = ExecutorBridge(executor_http, drop_authorization=True)
        client_under_test = http_executor(bridge)
    with gateway(gateway_engine, client_under_test) as client:
        response = _post(client, agent_key, refund_body(tenant.order_id, ALLOW_AMOUNT))

    assert bridge.statuses == [401]
    assert (response.status_code, response.json()["state"]) == (201, "UNKNOWN")  # not a guess
    request_id = uuid.UUID(response.json()["id"])
    grant_id = _grant_of(module_engine, request_id)
    assert grant_id is not None and grant_status(module_engine, grant_id) == "ISSUED"
    # The executor wrote nothing at all (not even a refusal event).
    assert _events(module_engine, request_id) == [
        "action.requested",
        "action.grant_issued",
        "action.outcome_unknown",
    ]
    _assert_no_effect(module_engine, tenant)
    _expire_after_reconcile(module_engine, tenant, request_id)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- F15 crash inside R (read-only tool) -----------------------------------------------------


def test_f15_crash_inside_r_is_503_without_result_then_reconciled(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    agent_key: str,
) -> None:
    executor = InProcessExecutor(executor_engine)
    idem = _key()
    crash = Crash()
    with gateway(gateway_engine, executor) as client:
        with hooks.installed({hooks.READ_BEFORE_COMMIT: crash}):
            response = _post(client, agent_key, read_body(tenant.order_id), idem)
        assert crash.hits == 1
        assert response.status_code == 503
        assert response.headers["content-type"] == "application/problem+json"
        assert "result" not in response.json()
        assert str(tenant.total_minor) not in response.text

        [request_id] = _ids(module_engine, tenant)
        assert state(module_engine, request_id) is ActionState.AUTHORIZED
        assert _events(module_engine, request_id) == ["action.requested"]

        [outcome] = _reconcile(module_engine, tenant)
        assert (outcome.to_state, outcome.reason_code) == (
            ActionState.EXPIRED,
            "DISPATCH_ABANDONED",
        )
        replay = _post(client, agent_key, read_body(tenant.order_id), idem)

    assert (replay.status_code, replay.json()["state"], replay.json()["result"]) == (
        200,
        "EXPIRED",
        None,
    )
    assert _events(module_engine, request_id) == ["action.requested", "action.expired"]
    assert _grant_of(module_engine, request_id) is None
    assert executor.calls == []
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def _ids(admin: Engine, tenant: Tenant) -> list[uuid.UUID]:
    with admin.connect() as connection:
        return list(
            connection.execute(
                text("SELECT id FROM action_requests WHERE tenant_id = :t ORDER BY created_at"),
                {"t": tenant.tenant_id},
            ).scalars()
        )


# F7 (response lost after T4 committed) and F11 (lock timeout in a revocation) are
# covered by existing tests, listed in docs/FAULT_MATRIX.md:
# - test_reconcile.py::test_a_lost_response_after_commit_stays_succeeded_and_needs_nothing
#   and test_execution.py::test_lost_response_after_commit_keeps_succeeded;
# - test_revocation.py::test_a_revocation_waiting_past_its_lock_timeout_changes_nothing_exit_1.
