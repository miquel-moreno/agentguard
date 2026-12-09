"""Integration: cumulative per-order refund limit (TASK-017, audit finding M01, gate C4,
PO decision C4 = B). Owner-run.

For a `refund.create` request on order O the policy thresholds see

    cumulative_minor = orders.refunded_minor(O)
                     + amounts of the OTHER refund.create requests on O in PENDING_APPROVAL,
                       AUTHORIZED, EXECUTING or UNKNOWN
                     + this request's amount_minor

T1 computes it under an exclusive advisory lock keyed by the order (after the shared
policy lock) and records it in `action_requests.cumulative_minor` (0012); T4 recomputes
it under the order row lock and fails the request (`CUMULATIVE_LIMIT_EXCEEDED`, no
effect, grant EXPIRED) when it grew beyond the recorded value. Thresholds are the seed's
constants: A = ALLOW_LIMIT_MINOR (auto-allow limit), P = APPROVAL_LIMIT_MINOR.

Real code paths: the gateway app (as `gateway_app`) with the in-process executor (T4 as
`executor_app`), or the same T1/T3/T4 functions the routes call. Every test ends with
`assert_global_invariants`, including a verifying audit chain for every request.
"""

import threading
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Connection, Engine, create_engine, text
from sqlalchemy.exc import DBAPIError

from agentguard.api.dispatch import Dispatcher
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.actions import ActionState, args_fingerprint, normalized_args, request_hash
from agentguard.domain.canonical import canonical_text
from agentguard.domain.execution import ReasonCode
from agentguard.domain.tools import validate_tool_call
from agentguard.persistence.actions import submit_action
from agentguard.persistence.grants import EngineGrantStore
from agentguard.seed import ALLOW_LIMIT_MINOR, APPROVAL_LIMIT_MINOR, apply_seed, seed_id
from tests.integration.dbutil import (
    APP_ROLES,
    CHECK_VIOLATION,
    INSUFFICIENT_PRIVILEGE,
    downgrade,
    expect_sqlstate,
    migrate,
    set_local_role,
)
from tests.integration.faults import api_key, bearer, gateway, refund_body
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    DEADLOCK_DETECTED,
    LOCK_NOT_AVAILABLE,
    approval_of,
    approve,
    grant_status,
    issue,
    move_grant_expiry,
    reject,
    state,
    submit,
    t4,
)
from tests.integration.services import (
    InProcessExecutor,
    Tenant,
    make_reviewer,
    make_tenant,
    refund_call,
)

pytestmark = pytest.mark.integration

A = ALLOW_LIMIT_MINOR
P = APPROVAL_LIMIT_MINOR
CONCURRENT_REQUESTS = 10
BARRIER_TIMEOUT = 10.0
RESULT_TIMEOUT = 60.0


# --- helpers ---------------------------------------------------------------------------------


@pytest.fixture
def executor(executor_engine: Engine) -> InProcessExecutor:
    return InProcessExecutor(executor_engine)


@pytest.fixture
def api(gateway_engine: Engine, executor: InProcessExecutor) -> Iterator[TestClient]:
    with gateway(gateway_engine, executor) as client:
        yield client


def _scalar(admin: Engine, sql: str, **params: Any) -> Any:
    with admin.connect() as connection:
        return connection.execute(text(sql), params).scalar_one()


def _recorded(admin: Engine, request_id: uuid.UUID) -> int | None:
    value: int | None = _scalar(
        admin, "SELECT cumulative_minor FROM action_requests WHERE id = :id", id=request_id
    )
    return value


def _refunded(admin: Engine, tenant: Tenant) -> int:
    value: int = _scalar(
        admin, "SELECT refunded_minor FROM orders WHERE id = :o", o=tenant.order_id
    )
    return value


def _refund_rows(admin: Engine, tenant: Tenant) -> tuple[int, int]:
    with admin.connect() as connection:
        row = connection.execute(
            text(
                "SELECT count(*) AS n, COALESCE(sum(amount_minor), 0) AS total "
                "FROM refunds WHERE tenant_id = :t"
            ),
            {"t": tenant.tenant_id},
        ).one()
    return int(row.n), int(row.total)


def _post(client: TestClient, key: str, tenant: Tenant, amount: int) -> Any:
    response = client.post(
        "/v1/actions",
        json=refund_body(tenant.order_id, amount),
        headers=bearer(key, **{"Idempotency-Key": f"cum-{uuid.uuid4().hex}"}),
    )
    assert response.status_code == 201, response.text
    return response.json()


def _events(admin: Engine, request_id: uuid.UUID) -> list[str]:
    with admin.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT event_type FROM audit_events WHERE payload->>'request_id' = :r ORDER BY id"
            ),
            {"r": str(request_id)},
        ).all()
    return [row.event_type for row in rows]


# --- I1 fragmentation ----------------------------------------------------------------------


def test_i1_two_auto_limit_refunds_on_one_order_need_approval_for_the_second(
    module_engine: Engine, api: TestClient
) -> None:
    tenant = make_tenant(module_engine, total_minor=2 * A + 2_000)
    key = api_key(module_engine, tenant.agent)

    first = _post(api, key, tenant, A)
    second = _post(api, key, tenant, A)

    assert (first["state"], first["decision"]["reason_code"]) == (
        "SUCCEEDED",
        "REFUND_WITHIN_AUTO_LIMIT",
    )
    assert (second["state"], second["decision"]["reason_code"]) == (
        "PENDING_APPROVAL",
        "REFUND_NEEDS_APPROVAL",
    )
    assert _recorded(module_engine, uuid.UUID(first["id"])) == A
    assert _recorded(module_engine, uuid.UUID(second["id"])) == 2 * A
    assert _refunded(module_engine, tenant) == A
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I2 deny band ------------------------------------------------------------------------------


def test_i2_one_unit_above_the_approval_limit_cumulatively_is_denied(
    module_engine: Engine, api: TestClient
) -> None:
    tenant = make_tenant(module_engine, total_minor=P + 5_000)
    key = api_key(module_engine, tenant.agent)

    done = _post(api, key, tenant, A)  # refunded A
    pending = _post(api, key, tenant, P - A)  # in flight: cumulative exactly P
    over = _post(api, key, tenant, 1)  # cumulative P + 1

    assert done["state"] == "SUCCEEDED"
    assert (pending["state"], _recorded(module_engine, uuid.UUID(pending["id"]))) == (
        "PENDING_APPROVAL",
        P,
    )
    assert (over["state"], over["decision"]["reason_code"]) == (
        "DENIED",
        "REFUND_ABOVE_APPROVAL_LIMIT",
    )
    assert _recorded(module_engine, uuid.UUID(over["id"])) == P + 1
    assert _refunded(module_engine, tenant) == A
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I3 concurrency -------------------------------------------------------------------------


def test_i3_concurrent_fragments_are_serialized_by_the_order_lock(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine
) -> None:
    tenant = make_tenant(module_engine, total_minor=2 * A)
    fragment = A // 5
    assert fragment * 5 == A
    barrier = threading.Barrier(CONCURRENT_REQUESTS)
    errors: list[str] = []
    lock = threading.Lock()

    def one(index: int) -> tuple[uuid.UUID, ActionState] | None:
        barrier.wait(BARRIER_TIMEOUT)
        try:
            with gateway_engine.begin() as connection:
                result = submit_action(
                    connection,
                    tenant.agent,
                    refund_call(tenant.order_id, fragment),
                    f"i3-{index}-{uuid.uuid4().hex}",
                    uuid.uuid4(),
                )
            action = result.action
            if action.state is ActionState.AUTHORIZED:  # what POST /v1/actions does next
                dispatcher = Dispatcher(
                    EngineGrantStore(gateway_engine), InProcessExecutor(executor_engine)
                )
                action = dispatcher.dispatch(tenant.tenant_id, action)
            return action.id, action.state
        except DBAPIError as error:
            with lock:
                errors.append(str(getattr(error.orig, "sqlstate", "?")))
            return None

    with ThreadPoolExecutor(max_workers=CONCURRENT_REQUESTS) as pool:
        futures = [pool.submit(one, i) for i in range(CONCURRENT_REQUESTS)]
        results = [f.result(timeout=RESULT_TIMEOUT) for f in futures]

    assert DEADLOCK_DETECTED not in errors and LOCK_NOT_AVAILABLE not in errors
    assert errors == []
    states = sorted(r[1].value for r in results if r is not None)
    assert states == ["PENDING_APPROVAL"] * 5 + ["SUCCEEDED"] * 5
    # Serialized decisions: each T1 saw every earlier one (in flight or refunded).
    recorded = sorted(_recorded(module_engine, r[0]) or 0 for r in results if r is not None)
    assert recorded == [fragment * k for k in range(1, CONCURRENT_REQUESTS + 1)]
    count, total = _refund_rows(module_engine, tenant)
    assert (count, total) == (5, A)
    assert _refunded(module_engine, tenant) == total
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I4 in-flight requests reserve their amount --------------------------------------------


def test_i4_a_pending_request_reserves_its_amount_until_rejected(
    module_engine: Engine, api: TestClient
) -> None:
    tenant = make_tenant(module_engine, total_minor=3 * A)
    reviewer = make_reviewer(module_engine, tenant, "reviewer-i4")
    agent = api_key(module_engine, tenant.agent)
    reviewer_key = api_key(module_engine, reviewer)

    big = _post(api, agent, tenant, A + 1_000)
    small = _post(api, agent, tenant, 1_000)
    assert big["state"] == "PENDING_APPROVAL"
    assert (small["state"], _recorded(module_engine, uuid.UUID(small["id"]))) == (
        "PENDING_APPROVAL",
        A + 2_000,
    )

    approval_id, _ = approval_of(module_engine, uuid.UUID(big["id"]))
    rejected = api.post(
        f"/v1/approvals/{approval_id}/reject",
        headers=bearer(reviewer_key, **{"X-Correlation-Id": str(uuid.uuid4())}),
    )
    assert rejected.status_code == 200, rejected.text
    assert state(module_engine, uuid.UUID(big["id"])) is ActionState.REJECTED

    after = _post(api, agent, tenant, 1_000)
    # Rejected no longer counts; the still-pending 1 000 does: 1 000 + 1 000.
    assert after["state"] == "SUCCEEDED"
    assert _recorded(module_engine, uuid.UUID(after["id"])) == 2_000
    assert _refunded(module_engine, tenant) == 1_000
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I5 the T4 re-check -----------------------------------------------------------------------


def _plant_in_flight_request_before(
    admin: Engine, tenant: Tenant, before: uuid.UUID, amount: int
) -> uuid.UUID:
    """Outside the protocol, on purpose (superuser): an AUTHORIZED refund.create request on
    the same order, reserved before `before` (TASK-022: a `reservation_seq` below every
    number the sequence hands out, `-before's`; it is also dated one second before it),
    with its `action.requested` event, so its own chain verifies. It never took the
    order lock, which is exactly the case the T4 re-check exists for."""
    planted = uuid.uuid4()
    call = refund_call(tenant.order_id, amount)
    args = normalized_args(call)
    with admin.begin() as connection:
        policy_sha = connection.execute(
            text("SELECT sha256 FROM policy_versions WHERE id = :p"), {"p": tenant.policy_id}
        ).scalar_one()
        correlation = uuid.uuid4()
        connection.execute(
            text(
                "INSERT INTO action_requests (id, tenant_id, agent_id, tool_id, tool_version, "
                "resource_id, args_canonical, args_fingerprint, request_hash, idempotency_key, "
                "correlation_id, state, effect, reason_code, rule_id, policy_version_id, "
                "policy_sha256, decided_at, created_at, updated_at, reservation_seq) "
                "SELECT :id, :t, :agent, 'refund.create', 1, :order, :args, :fp, :hash, :key, "
                ":corr, 'AUTHORIZED', 'allow', 'REFUND_WITHIN_AUTO_LIMIT', "
                "'refund-allow-small', :policy, :sha, x.created_at - interval '1 second', "
                "x.created_at - interval '1 second', x.created_at - interval '1 second', "
                "-x.reservation_seq "
                "FROM action_requests x WHERE x.id = :before"
            ),
            {
                "id": planted,
                "t": tenant.tenant_id,
                "agent": tenant.agent.principal_id,
                "order": tenant.order_id,
                "args": canonical_text(args),
                "fp": args_fingerprint(
                    tenant_id=tenant.tenant_id,
                    principal_id=tenant.agent.principal_id,
                    tool_id="refund.create",
                    tool_version=1,
                    resource_id=tenant.order_id,
                    args=args,
                    request_id=planted,
                    policy_version_id=tenant.policy_id,
                ),
                "hash": request_hash("refund.create", 1, args),
                "key": f"planted-{planted.hex}",
                "corr": correlation,
                "policy": tenant.policy_id,
                "sha": policy_sha,
                "before": before,
            },
        )
        connection.execute(
            text(
                "INSERT INTO audit_events "
                "(tenant_id, actor_type, actor_id, event_type, correlation_id, payload) "
                "VALUES (:t, 'agent', :actor, 'action.requested', :corr, CAST(:payload AS jsonb))"
            ),
            {
                "t": tenant.tenant_id,
                "actor": str(tenant.agent.principal_id),
                "corr": correlation,
                "payload": canonical_text(
                    {
                        "request_id": str(planted),
                        "tool_id": "refund.create",
                        "tool_version": 1,
                        "effect": "allow",
                        "reason_code": "REFUND_WITHIN_AUTO_LIMIT",
                    }
                ),
            },
        )
    return planted


def test_i5_t4_fails_when_the_cumulative_grew_beyond_the_recorded_one(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine
) -> None:
    tenant = make_tenant(module_engine, total_minor=3 * A)
    action = submit(gateway_engine, tenant.agent, tenant.order_id, 1_000)
    assert action.state is ActionState.AUTHORIZED
    assert _recorded(module_engine, action.id) == 1_000
    grant_id = issue(gateway_engine, tenant, action)  # T3

    # Between T3 and T4: an in-flight request that T1 never saw (dated before it).
    planted = _plant_in_flight_request_before(module_engine, tenant, action.id, A)

    outcome = t4(executor_engine, grant_id)

    assert (outcome.state, outcome.reason_code) == (
        ActionState.FAILED,
        ReasonCode.CUMULATIVE_LIMIT_EXCEEDED,
    )
    assert state(module_engine, action.id) is ActionState.FAILED
    assert grant_status(module_engine, grant_id) == "EXPIRED"
    assert _refund_rows(module_engine, tenant) == (0, 0)
    assert _refunded(module_engine, tenant) == 0
    assert _events(module_engine, action.id) == [
        "action.requested",
        "action.grant_issued",
        "action.failed",
    ]
    assert state(module_engine, planted) is ActionState.AUTHORIZED  # untouched
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_i5_a_request_decided_after_this_one_does_not_count_in_its_t4(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine
) -> None:
    # The later request already counted this one in its own T1, so T4 of this one only
    # counts what T1 serialized before it: no false CUMULATIVE_LIMIT_EXCEEDED.
    tenant = make_tenant(module_engine, total_minor=3 * A)
    first = submit(gateway_engine, tenant.agent, tenant.order_id, 1_000)
    grant_id = issue(gateway_engine, tenant, first)
    later = submit(gateway_engine, tenant.agent, tenant.order_id, A)
    assert later.state is ActionState.PENDING_APPROVAL
    assert _recorded(module_engine, later.id) == A + 1_000

    outcome = t4(executor_engine, grant_id)

    assert (outcome.state, outcome.reason_code) == (ActionState.SUCCEEDED, ReasonCode.EXECUTED)
    assert _refunded(module_engine, tenant) == 1_000
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_i5_a_pre_0012_request_without_a_recorded_cumulative_fails_closed(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine
) -> None:
    tenant = make_tenant(module_engine, total_minor=3 * A)
    action = submit(gateway_engine, tenant.agent, tenant.order_id, 1_000)
    grant_id = issue(gateway_engine, tenant, action)
    # A historic row: 0012 leaves NULL. Only the migration owner with the guard trigger
    # disabled for this one statement can produce it on a new row.
    with module_engine.begin() as connection:
        connection.execute(
            text("ALTER TABLE action_requests DISABLE TRIGGER trg_action_requests_guard")
        )
        connection.execute(
            text("UPDATE action_requests SET cumulative_minor = NULL WHERE id = :id"),
            {"id": action.id},
        )
        connection.execute(
            text("ALTER TABLE action_requests ENABLE TRIGGER trg_action_requests_guard")
        )

    outcome = t4(executor_engine, grant_id)

    assert (outcome.state, outcome.reason_code) == (
        ActionState.FAILED,
        ReasonCode.CUMULATIVE_LIMIT_EXCEEDED,
    )
    assert grant_status(module_engine, grant_id) == "EXPIRED"
    assert _refund_rows(module_engine, tenant) == (0, 0)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I8 T4 re-evaluation: positive controls with the monotone demo policy (TASK-022) ------
#
# The adversarial case (a non-monotone policy, a reservation leaving flight) is the R01
# regression, tests/regressions_db/test_r01_reservation_cancel.py. With the demo policy
# a lower cumulative never makes the outcome stricter, so the re-evaluation never fails
# a legitimate request, and a less strict outcome never relaxes one.


def test_i8_an_earlier_reservation_leaving_flight_never_fails_a_later_request(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine
) -> None:
    tenant = make_tenant(module_engine, total_minor=3 * A)
    earlier = submit(gateway_engine, tenant.agent, tenant.order_id, A - 1_000)
    later = submit(gateway_engine, tenant.agent, tenant.order_id, 1_000)
    assert (earlier.state, later.state) == (ActionState.AUTHORIZED, ActionState.AUTHORIZED)
    assert _recorded(module_engine, later.id) == A
    earlier_grant = issue(gateway_engine, tenant, earlier)
    later_grant = issue(gateway_engine, tenant, later)
    # The earlier reservation leaves flight without an effect: its grant expires in T4.
    move_grant_expiry(module_engine, earlier_grant, -120)
    assert t4(executor_engine, earlier_grant).state is ActionState.EXPIRED

    outcome = t4(executor_engine, later_grant)  # cumulative now 1 000: allow, as obtained

    assert (outcome.state, outcome.reason_code) == (ActionState.SUCCEEDED, ReasonCode.EXECUTED)
    assert _refunded(module_engine, tenant) == 1_000
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_i8_an_approved_request_whose_outcome_became_less_strict_executes_as_approved(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine
) -> None:
    tenant = make_tenant(module_engine, total_minor=3 * A)
    reviewer = make_reviewer(module_engine, tenant, "reviewer-i8")
    earlier = submit(gateway_engine, tenant.agent, tenant.order_id, A + 1_000)
    later = submit(gateway_engine, tenant.agent, tenant.order_id, 1_000)
    assert (earlier.state, later.state) == (
        ActionState.PENDING_APPROVAL,
        ActionState.PENDING_APPROVAL,
    )
    later_approval, _ = approval_of(module_engine, later.id)
    assert approve(gateway_engine, reviewer, later_approval) is not None
    earlier_approval, _ = approval_of(module_engine, earlier.id)
    assert reject(gateway_engine, reviewer, earlier_approval) is not None
    grant_id = issue(gateway_engine, tenant, later)

    outcome = t4(executor_engine, grant_id)  # cumulative now 1 000: allow < require_approval

    assert (outcome.state, outcome.reason_code) == (ActionState.SUCCEEDED, ReasonCode.EXECUTED)
    assert _refunded(module_engine, tenant) == 1_000
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I7 migration 0012 ------------------------------------------------------------------------

ACME = seed_id("acme/tenant")
ACME_ORDER = seed_id("acme/order-1")
ACME_AGENT = Principal(
    ACME, "acme", PrincipalType.AGENT, seed_id("acme/agent/support-bot"), "support-bot"
)
_UPDATE_CUMULATIVE = "UPDATE action_requests SET cumulative_minor = 1 WHERE id = :id"


@pytest.fixture
def request_id(db: Connection) -> uuid.UUID:
    result = submit_action(
        db, ACME_AGENT, refund_call(ACME_ORDER, 100), f"i7-{uuid.uuid4().hex}", uuid.uuid4()
    )
    return result.action.id


def test_i7_refund_requests_record_their_cumulative_and_reads_do_not(db: Connection) -> None:
    refund = submit_action(db, ACME_AGENT, refund_call(ACME_ORDER, 100), "i7-r", uuid.uuid4())
    read = submit_action(
        db,
        ACME_AGENT,
        validate_tool_call("orders.read", 1, {"order_id": str(ACME_ORDER)}),
        "i7-o",
        uuid.uuid4(),
    )
    values: dict[uuid.UUID, int | None] = dict(
        db.execute(
            text("SELECT id, cumulative_minor FROM action_requests WHERE id IN (:a, :b)"),
            {"a": refund.action.id, "b": read.action.id},
        ).all()
    )
    assert values[read.action.id] is None
    recorded = values[refund.action.id]
    assert recorded is not None and recorded >= 100


@pytest.mark.parametrize("role", APP_ROLES)
def test_i7_no_app_role_may_update_the_cumulative(
    db: Connection, request_id: uuid.UUID, role: str
) -> None:
    set_local_role(db, role)
    expect_sqlstate(db, _UPDATE_CUMULATIVE, {"id": request_id}, INSUFFICIENT_PRIVILEGE)


def test_i7_the_guard_trigger_binds_the_owner_too(db: Connection, request_id: uuid.UUID) -> None:
    expect_sqlstate(
        db, _UPDATE_CUMULATIVE, {"id": request_id}, CHECK_VIOLATION, "action_requests_immutable"
    )


def test_i7_column_privileges_come_from_the_existing_table_grants(db: Connection) -> None:
    def allowed(role: str, privilege: str) -> bool:
        value: bool = db.execute(
            text("SELECT has_column_privilege(:role, 'action_requests', 'cumulative_minor', :p)"),
            {"role": role, "p": privilege},
        ).scalar_one()
        return value

    assert allowed("agentguard_gateway", "INSERT")
    assert allowed("agentguard_gateway", "SELECT")
    assert allowed("agentguard_executor", "SELECT")
    assert not allowed("agentguard_executor", "INSERT")
    for role in APP_ROLES:
        assert not allowed(role, "UPDATE"), role


def _column(connection: Connection) -> tuple[str, str] | None:
    row = connection.execute(
        text(
            "SELECT data_type, is_nullable FROM information_schema.columns "
            "WHERE table_name = 'action_requests' AND column_name = 'cumulative_minor'"
        )
    ).one_or_none()
    return None if row is None else (str(row.data_type), str(row.is_nullable))


_HISTORIC_INSERT = (
    "INSERT INTO action_requests (id, tenant_id, agent_id, tool_id, tool_version, resource_id, "
    "args_canonical, args_fingerprint, request_hash, idempotency_key, correlation_id, state, "
    "effect, reason_code) VALUES (:id, :t, :agent, 'refund.create', 1, :order, :args, "
    "repeat('a', 64), repeat('b', 64), 'historic-1', gen_random_uuid(), 'DENIED', 'deny', "
    "'NO_POLICY')"
)


def test_i7_0012_round_trip_keeps_historic_rows_null(fresh_database_url: str) -> None:
    migrate(fresh_database_url, "0011_policy_lifecycle")
    engine = create_engine(fresh_database_url)
    historic = uuid.uuid4()
    try:
        with engine.begin() as connection:
            apply_seed(connection)
            assert _column(connection) is None
            connection.execute(
                text(_HISTORIC_INSERT),
                {
                    "id": historic,
                    "t": ACME,
                    "agent": ACME_AGENT.principal_id,
                    "order": ACME_ORDER,
                    "args": canonical_text(normalized_args(refund_call(ACME_ORDER, 100))),
                },
            )
        migrate(fresh_database_url)
        with engine.connect() as connection:
            assert _column(connection) == ("bigint", "YES")
            value = connection.execute(
                text("SELECT cumulative_minor FROM action_requests WHERE id = :id"),
                {"id": historic},
            ).scalar_one()
            assert value is None
        downgrade(fresh_database_url, "0011_policy_lifecycle")
        with engine.connect() as connection:
            assert _column(connection) is None
        migrate(fresh_database_url)
        with engine.connect() as connection:
            assert _column(connection) == ("bigint", "YES")
    finally:
        engine.dispose()
