"""Integration: the reservation order `action_requests.reservation_seq` (migration
`0014_reservation_seq`, TASK-022; second external review R06 with R01). Owner-run.

- R06: two requests on one order whose `created_at` are equal (or step backwards) are
  ordered by their sequence numbers, never by their UUIDs: T4's cumulative before each
  one counts exactly the reservations drawn before it.
- A new request draws a number above every existing one; the column is NOT NULL,
  UNIQUE and immutable (the guard trigger binds the owner; no app role may update it).
- Only the gateway may draw numbers (USAGE on the sequence); no other role holds a
  privilege on it.
- 0014 works on a non-empty database: existing rows are numbered in the old
  `(created_at, id)` order and the sequence continues after them; the downgrade drops
  the column, its constraint, its index and the sequence, and the upgrade runs again.
"""

import uuid

import pytest
from sqlalchemy import Connection, Engine, create_engine, text

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.actions import ActionState, normalized_args
from agentguard.domain.canonical import canonical_text
from agentguard.persistence.actions import submit_action
from agentguard.persistence.cumulative import cumulative_before_t4
from agentguard.seed import apply_seed, seed_id
from tests.integration.dbutil import (
    ALL_ROLES,
    APP_ROLES,
    CHECK_VIOLATION,
    GATEWAY,
    INSUFFICIENT_PRIVILEGE,
    downgrade,
    expect_sqlstate,
    migrate,
    set_local_role,
)
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import submit
from tests.integration.services import make_tenant, refund_call

pytestmark = pytest.mark.integration

SEQUENCE = "action_requests_reservation_seq"
ACME = seed_id("acme/tenant")
ACME_ORDER = seed_id("acme/order-1")
ACME_AGENT = Principal(
    ACME, "acme", PrincipalType.AGENT, seed_id("acme/agent/support-bot"), "support-bot"
)

_DISABLE_GUARD = "ALTER TABLE action_requests DISABLE TRIGGER trg_action_requests_guard"
_ENABLE_GUARD = "ALTER TABLE action_requests ENABLE TRIGGER trg_action_requests_guard"


def _seq(connection: Connection, request_id: uuid.UUID) -> int:
    value: int = connection.execute(
        text("SELECT reservation_seq FROM action_requests WHERE id = :id"), {"id": request_id}
    ).scalar_one()
    return value


# --- R06: ties and clock steps no longer matter -------------------------------------------


@pytest.mark.parametrize("clock", ["equal", "backwards"])
def test_r06_t4_counts_by_reservation_order_whatever_the_timestamps(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, clock: str
) -> None:
    tenant = make_tenant(module_engine, total_minor=10_000)
    first = submit(gateway_engine, tenant.agent, tenant.order_id, 1_000)
    second = submit(gateway_engine, tenant.agent, tenant.order_id, 2_000)
    assert (first.state, second.state) == (ActionState.AUTHORIZED, ActionState.AUTHORIZED)

    # Outside the protocol (superuser, guard disabled for this one statement): the second
    # request's creation time becomes equal to the first's, or one second before it (a
    # clock step backwards). Its UUID may sort either way.
    shift = "0 seconds" if clock == "equal" else "1 second"
    with module_engine.begin() as connection:
        connection.execute(text(_DISABLE_GUARD))
        connection.execute(
            text(
                "UPDATE action_requests SET created_at = "
                "(SELECT created_at FROM action_requests WHERE id = :first) "
                "- CAST(:shift AS interval) WHERE id = :second"
            ),
            {"first": first.id, "second": second.id, "shift": shift},
        )
        connection.execute(text(_ENABLE_GUARD))

    with executor_engine.connect() as connection:
        assert _seq(connection, first.id) < _seq(connection, second.id)
        before_first = cumulative_before_t4(connection, tenant.tenant_id, tenant.order_id, first.id)
        before_second = cumulative_before_t4(
            connection, tenant.tenant_id, tenant.order_id, second.id
        )

    assert (before_first, before_second) == (0, 1_000)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- the column ------------------------------------------------------------------------------


def test_a_new_request_draws_a_number_above_every_existing_one(db: Connection) -> None:
    a = submit_action(db, ACME_AGENT, refund_call(ACME_ORDER, 100), "seq-a", uuid.uuid4())
    b = submit_action(db, ACME_AGENT, refund_call(ACME_ORDER, 100), "seq-b", uuid.uuid4())
    highest_before_b = db.execute(
        text("SELECT max(reservation_seq) FROM action_requests WHERE id <> :b"),
        {"b": b.action.id},
    ).scalar_one()
    assert _seq(db, a.action.id) < _seq(db, b.action.id)
    assert _seq(db, b.action.id) > highest_before_b


def test_the_column_is_not_null_unique_with_a_sequence_default(db: Connection) -> None:
    column = db.execute(
        text(
            "SELECT data_type, is_nullable, column_default FROM information_schema.columns "
            "WHERE table_name = 'action_requests' AND column_name = 'reservation_seq'"
        )
    ).one()
    assert (column.data_type, column.is_nullable) == ("bigint", "NO")
    assert column.column_default == f"nextval('{SEQUENCE}'::regclass)"
    unique = db.execute(
        text(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conname = 'uq_action_requests_reservation_seq'"
        )
    ).scalar_one()
    assert unique == "UNIQUE (reservation_seq)"
    sequence = db.execute(
        text(
            "SELECT data_type::text AS data_type, cycle, cache_size FROM pg_sequences "
            "WHERE sequencename = :s"
        ),
        {"s": SEQUENCE},
    ).one()
    assert (sequence.data_type, sequence.cycle, sequence.cache_size) == ("bigint", False, 1)


def test_the_cumulative_index_matches_the_queries(db: Connection) -> None:
    definition = db.execute(
        text("SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_action_requests_reservation'")
    ).scalar_one()
    assert definition.endswith(
        "ON public.action_requests USING btree (tenant_id, resource_id, tool_id, reservation_seq)"
    )


_UPDATE_SEQ = (
    "UPDATE action_requests SET reservation_seq = reservation_seq + 1000000 WHERE id = :id"
)


@pytest.fixture
def request_id(db: Connection) -> uuid.UUID:
    result = submit_action(
        db, ACME_AGENT, refund_call(ACME_ORDER, 100), f"seq-{uuid.uuid4().hex}", uuid.uuid4()
    )
    return result.action.id


def test_the_guard_trigger_freezes_the_number_for_the_owner_too(
    db: Connection, request_id: uuid.UUID
) -> None:
    expect_sqlstate(
        db, _UPDATE_SEQ, {"id": request_id}, CHECK_VIOLATION, "action_requests_immutable"
    )


@pytest.mark.parametrize("role", APP_ROLES)
def test_no_app_role_may_update_the_number(
    db: Connection, request_id: uuid.UUID, role: str
) -> None:
    set_local_role(db, role)
    expect_sqlstate(db, _UPDATE_SEQ, {"id": request_id}, INSUFFICIENT_PRIVILEGE)


@pytest.mark.parametrize("role", ALL_ROLES)
def test_only_the_gateway_may_draw_numbers(db: Connection, role: str) -> None:
    usage = db.execute(
        text("SELECT has_sequence_privilege(:role, :s, 'USAGE')"), {"role": role, "s": SEQUENCE}
    ).scalar_one()
    update = db.execute(
        text("SELECT has_sequence_privilege(:role, :s, 'UPDATE')"), {"role": role, "s": SEQUENCE}
    ).scalar_one()
    assert (usage, update) == (role == GATEWAY, False)


def test_every_role_that_reads_requests_reads_the_number(db: Connection) -> None:
    for role in ("agentguard_gateway", "agentguard_executor", "agentguard_policy_admin"):
        readable = db.execute(
            text(
                "SELECT has_column_privilege(:role, 'action_requests', 'reservation_seq', 'SELECT')"
            ),
            {"role": role},
        ).scalar_one()
        assert readable is True, role


# --- migration 0014 on a non-empty database ----------------------------------------------------

_HISTORIC_INSERT = (
    "INSERT INTO action_requests (id, tenant_id, agent_id, tool_id, tool_version, resource_id, "
    "args_canonical, args_fingerprint, request_hash, idempotency_key, correlation_id, state, "
    "effect, reason_code, created_at, updated_at) VALUES (:id, :t, :agent, 'refund.create', 1, "
    ":order, :args, repeat('a', 64), repeat('b', 64), :key, gen_random_uuid(), 'DENIED', "
    "'deny', 'NO_POLICY', :created, :created)"
)


def _schema(connection: Connection) -> tuple[bool, bool, bool]:
    """(column, sequence, index) exist."""
    row = connection.execute(
        text(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns "
            "WHERE table_name = 'action_requests' AND column_name = 'reservation_seq'), "
            "to_regclass(:s) IS NOT NULL, "
            "to_regclass('public.ix_action_requests_reservation') IS NOT NULL"
        ),
        {"s": f"public.{SEQUENCE}"},
    ).one()
    return bool(row[0]), bool(row[1]), bool(row[2])


def test_0014_numbers_existing_rows_in_the_old_order_and_round_trips(
    fresh_database_url: str,
) -> None:
    migrate(fresh_database_url, "0013_operator_roles")
    engine = create_engine(fresh_database_url)
    # Two rows created at the same instant (ordered by id: low before high) and one later.
    low = uuid.UUID("00000000-0000-4000-8000-000000000001")
    high = uuid.UUID("ffffffff-ffff-4fff-bfff-ffffffffffff")
    later = uuid.uuid4()
    args = canonical_text(normalized_args(refund_call(ACME_ORDER, 100)))
    try:
        with engine.begin() as connection:
            apply_seed(connection)
            assert _schema(connection) == (False, False, False)
            for request_id, key, created in (
                # Long past: a row created now always sorts after these three.
                (later, "historic-later", "2020-01-01T00:00:01+00:00"),
                (high, "historic-high", "2020-01-01T00:00:00+00:00"),
                (low, "historic-low", "2020-01-01T00:00:00+00:00"),
            ):
                connection.execute(
                    text(_HISTORIC_INSERT),
                    {
                        "id": request_id,
                        "t": ACME,
                        "agent": ACME_AGENT.principal_id,
                        "order": ACME_ORDER,
                        "args": args,
                        "key": key,
                        "created": created,
                    },
                )

        migrate(fresh_database_url)
        with engine.connect() as connection:
            assert _schema(connection) == (True, True, True)
            assert [_seq(connection, r) for r in (low, high, later)] == [1, 2, 3]
        with engine.begin() as connection:
            fresh = submit_action(
                connection, ACME_AGENT, refund_call(ACME_ORDER, 100), "after-0014", uuid.uuid4()
            )
            assert _seq(connection, fresh.action.id) == 4

        downgrade(fresh_database_url, "0013_operator_roles")
        with engine.connect() as connection:
            assert _schema(connection) == (False, False, False)
            constraint = connection.execute(
                text(
                    "SELECT count(*) FROM pg_constraint "
                    "WHERE conname = 'uq_action_requests_reservation_seq'"
                )
            ).scalar_one()
            assert constraint == 0

        migrate(fresh_database_url)
        with engine.connect() as connection:
            assert _schema(connection) == (True, True, True)
            assert [_seq(connection, r) for r in (low, high, later)] == [1, 2, 3]
            assert connection.execute(
                text("SELECT has_sequence_privilege(:g, :s, 'USAGE')"),
                {"g": GATEWAY, "s": SEQUENCE},
            ).scalar_one()
    finally:
        engine.dispose()
