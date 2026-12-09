"""Integration: honest errors and safe retries (TASK-017, audit finding M05, gate C4).
Owner-run.

- F15 (R fails after T1 committed): the 503 no longer claims that nothing was recorded;
  it tells the client to replay the same Idempotency-Key, and that replay returns the
  stored state (200), never a new request.
- An executor `InvariantViolationError` (injected at `t4.before_commit`, after T4's
  writes, through the pause-point fault style of the matrix) is the executor's fixed 503;
  T4 rolled back, the gateway records UNKNOWN, and the reconciler resolves it as today.

Every test ends with `assert_global_invariants` (audit chains included).
"""

import datetime
import threading
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from agentguard.domain.actions import ActionState
from agentguard.executor.service import InvariantViolationError
from agentguard.persistence.reconcile import ReconcileOutcome, run_reconciliation
from agentguard.testing import hooks
from agentguard.testing.hooks import Crash
from tests.integration.faults import (
    ExecutorBridge,
    api_key,
    bearer,
    executor_app,
    gateway,
    http_executor,
    read_body,
    refund_body,
)
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    ALLOW_AMOUNT,
    enable_pause_points,
    grant_status,
    move_grant_expiry,
    state,
)
from tests.integration.services import InProcessExecutor, Tenant, make_tenant

pytestmark = pytest.mark.integration

HONEST_DETAIL = (
    "The request could not be completed or confirmed. Retry with the same "
    "Idempotency-Key to read its outcome; do not create a new request."
)


@pytest.fixture(autouse=True)
def _pause_points(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from enable_pause_points(monkeypatch)


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=12_000)


@pytest.fixture
def agent_key(module_engine: Engine, tenant: Tenant) -> str:
    return api_key(module_engine, tenant.agent)


def _post(client: TestClient, key: str, body: dict[str, Any], idem: str) -> Any:
    return client.post("/v1/actions", json=body, headers=bearer(key, **{"Idempotency-Key": idem}))


def _ids(admin: Engine, tenant: Tenant) -> list[uuid.UUID]:
    with admin.connect() as connection:
        return list(
            connection.execute(
                text("SELECT id FROM action_requests WHERE tenant_id = :t ORDER BY created_at"),
                {"t": tenant.tenant_id},
            ).scalars()
        )


def _events(admin: Engine, request_id: uuid.UUID) -> list[str]:
    with admin.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT event_type FROM audit_events WHERE payload->>'request_id' = :r ORDER BY id"
            ),
            {"r": str(request_id)},
        ).all()
    return [row.event_type for row in rows]


def _refunds(admin: Engine, tenant: Tenant) -> int:
    with admin.connect() as connection:
        count: int = connection.execute(
            text("SELECT count(*) FROM refunds WHERE tenant_id = :t"), {"t": tenant.tenant_id}
        ).scalar_one()
    return count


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


# --- I6a: F15, the 503 after T1 committed -------------------------------------------------


def test_i6_f15_the_503_is_honest_and_the_same_key_replays_the_stored_state(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    agent_key: str,
) -> None:
    idem = f"m05-{uuid.uuid4().hex}"
    crash = Crash()
    with gateway(gateway_engine, InProcessExecutor(executor_engine)) as client:
        with hooks.installed({hooks.READ_BEFORE_COMMIT: crash}):
            response = _post(client, agent_key, read_body(tenant.order_id), idem)
        assert crash.hits == 1
        assert response.status_code == 503
        assert response.headers["content-type"] == "application/problem+json"
        problem = response.json()
        assert (problem["code"], problem["detail"]) == ("DATABASE_UNAVAILABLE", HONEST_DETAIL)
        assert "Nothing was recorded" not in response.text

        # T1 did commit: the request exists. The same key reads it back, unchanged.
        [request_id] = _ids(module_engine, tenant)
        replay = _post(client, agent_key, read_body(tenant.order_id), idem)

    assert replay.status_code == 200
    assert (replay.json()["id"], replay.json()["state"], replay.json()["result"]) == (
        str(request_id),
        "AUTHORIZED",
        None,
    )
    assert _ids(module_engine, tenant) == [request_id]  # no second request
    assert _events(module_engine, request_id) == ["action.requested"]

    [outcome] = _reconcile(module_engine, tenant)
    assert (outcome.to_state, outcome.reason_code) == (ActionState.EXPIRED, "DISPATCH_ABANDONED")
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I6b: an executor invariant violation ------------------------------------------------


class InvariantViolation:
    """Pause-point callback raising InvariantViolationError once (what a 0-row conditional
    consumption raises), inside T4's open transaction, after every T4 write."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.hits = 0

    def __call__(self) -> None:
        with self._lock:
            first = self.hits == 0
            self.hits += 1
        if first:
            raise InvariantViolationError("injected: conditional update hit 0 rows")


def test_i6_an_executor_invariant_violation_is_a_503_then_unknown_then_reconciled(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    agent_key: str,
) -> None:
    violation = InvariantViolation()
    with executor_app(executor_engine) as executor_http:
        bridge = ExecutorBridge(executor_http)
        with (
            gateway(gateway_engine, http_executor(bridge)) as client,
            hooks.installed({hooks.T4_BEFORE_COMMIT: violation}),
        ):
            response = _post(
                client, agent_key, refund_body(tenant.order_id, ALLOW_AMOUNT), uuid.uuid4().hex
            )

    assert violation.hits == 1
    assert bridge.statuses == [503]  # not a plain 500
    assert (response.status_code, response.json()["state"]) == (201, "UNKNOWN")
    request_id = uuid.UUID(response.json()["id"])
    with module_engine.connect() as connection:
        grant_id = connection.execute(
            text("SELECT id FROM execution_grants WHERE action_request_id = :r"), {"r": request_id}
        ).scalar_one()
    assert grant_status(module_engine, grant_id) == "ISSUED"  # T4 rolled back entirely
    assert _refunds(module_engine, tenant) == 0
    assert _events(module_engine, request_id) == [
        "action.requested",
        "action.grant_issued",
        "action.outcome_unknown",
    ]

    # As today: after the grant's deadline (moved into the past) the reconciler expires it.
    move_grant_expiry(module_engine, grant_id, -120)
    outcomes = [o for o in _reconcile(module_engine, tenant) if o.request_id == request_id]
    assert [(o.to_state, o.reason_code) for o in outcomes] == [
        (ActionState.EXPIRED, "RECONCILED_NO_EFFECT")
    ]
    assert state(module_engine, request_id) is ActionState.EXPIRED
    assert _refunds(module_engine, tenant) == 0
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)
