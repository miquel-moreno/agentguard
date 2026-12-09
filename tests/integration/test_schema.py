"""Integration: migration round trip and schema constraints (0002_core_schema).

Refunds reference an existing action request of their tenant since 0006, so the refund
tests create one first (as the superuser, inside the rolled-back test transaction).

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import uuid

import pytest
from sqlalchemy import Connection, create_engine, text
from sqlalchemy.exc import DBAPIError

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.tools import validate_tool_call
from agentguard.persistence.actions import submit_action
from agentguard.seed import apply_seed, seed_id
from tests.integration.dbutil import (
    APP_ROLES,
    CHECK_VIOLATION,
    CORE_TABLES,
    FOREIGN_KEY_VIOLATION,
    UNIQUE_VIOLATION,
    downgrade,
    expect_sqlstate,
    head_revision,
    migrate,
)

pytestmark = pytest.mark.integration

ACME = seed_id("acme/tenant")
GLOBEX = seed_id("globex/tenant")
ACME_CUSTOMER = seed_id("acme/customer/ada")
GLOBEX_CUSTOMER = seed_id("globex/customer/cora")
ACME_ORDER = seed_id("acme/order-1")
GLOBEX_ORDER = seed_id("globex/order-1")


def _request_id(db: Connection, tenant: str, order_id: uuid.UUID) -> uuid.UUID:
    """A real action request of `tenant` (seeded agent support-bot)."""
    principal = Principal(
        seed_id(f"{tenant}/tenant"),
        tenant,
        PrincipalType.AGENT,
        seed_id(f"{tenant}/agent/support-bot"),
        "support-bot",
    )
    call = validate_tool_call(
        "refund.create", 1, {"order_id": str(order_id), "amount_minor": 100, "currency": "EUR"}
    )
    result = submit_action(db, principal, call, f"schema-{uuid.uuid4().hex}", uuid.uuid4())
    return result.action.id


_ROLE_GRANTS_SQL = """
SELECT c.relname, r.rolname, a.privilege_type
FROM pg_catalog.pg_class c
CROSS JOIN LATERAL aclexplode(c.relacl) a
JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
WHERE c.relnamespace = 'public'::regnamespace AND r.rolname = ANY(:roles)
UNION ALL
SELECT c.relname || '.' || att.attname, r.rolname, a.privilege_type
FROM pg_catalog.pg_attribute att
JOIN pg_catalog.pg_class c ON c.oid = att.attrelid
CROSS JOIN LATERAL aclexplode(att.attacl) a
JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
WHERE c.relnamespace = 'public'::regnamespace AND r.rolname = ANY(:roles)
UNION ALL
SELECT n.nspname, r.rolname, a.privilege_type
FROM pg_catalog.pg_namespace n
CROSS JOIN LATERAL aclexplode(n.nspacl) a
JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
WHERE n.nspname = 'public' AND r.rolname = ANY(:roles)
"""


def _existing_tables(connection: Connection) -> set[str]:
    rows = connection.execute(
        text("SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = 'public'")
    )
    return {row[0] for row in rows} & set(CORE_TABLES)


def test_upgrade_downgrade_upgrade_round_trip(fresh_database_url: str) -> None:
    engine = create_engine(fresh_database_url)
    try:
        migrate(fresh_database_url)
        with engine.begin() as connection:
            first = apply_seed(connection)

        # 0003 down: grants gone (table, column, sequence, schema), roles kept.
        downgrade(fresh_database_url, "0002_core_schema")
        with engine.connect() as connection:
            grants = connection.execute(text(_ROLE_GRANTS_SQL), {"roles": list(APP_ROLES)}).all()
            assert grants == []
            existing_roles = connection.execute(
                text("SELECT rolname FROM pg_catalog.pg_roles WHERE rolname = ANY(:roles)"),
                {"roles": list(APP_ROLES)},
            ).scalars()
            assert set(existing_roles) == set(APP_ROLES)

        # 0002 down (with data present): every core table dropped.
        downgrade(fresh_database_url, "0001_baseline")
        with engine.connect() as connection:
            assert _existing_tables(connection) == set()
            version = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
            assert version == "0001_baseline"

        migrate(fresh_database_url)
        with engine.begin() as connection:
            assert _existing_tables(connection) == set(CORE_TABLES)
            version = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
            assert version == head_revision()
            assert apply_seed(connection) == first
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE orders SET refunded_minor = total_minor + 1 WHERE id = :order_id",
        "UPDATE orders SET refunded_minor = -1 WHERE id = :order_id",
    ],
)
def test_refunded_outside_zero_to_total_is_rejected(db: Connection, sql: str) -> None:
    expect_sqlstate(
        db,
        sql,
        {"order_id": ACME_ORDER},
        CHECK_VIOLATION,
        "ck_orders_refunded_within_total",
    )


def test_refunded_equal_to_total_is_accepted(db: Connection) -> None:
    result = db.execute(
        text("UPDATE orders SET refunded_minor = total_minor WHERE id = :order_id"),
        {"order_id": ACME_ORDER},
    )
    assert result.rowcount == 1


_INSERT_ORDER = (
    "INSERT INTO orders (tenant_id, customer_id, total_minor, currency) "
    "VALUES (:tenant_id, :customer_id, :total_minor, :currency)"
)


@pytest.mark.parametrize("currency", ["eur", "EU", "E1R", "EURO"])
def test_bad_currency_is_rejected(db: Connection, currency: str) -> None:
    params = {
        "tenant_id": ACME,
        "customer_id": ACME_CUSTOMER,
        "total_minor": 1000,
        "currency": currency,
    }
    if len(currency) > 3:
        # CHAR(3) rejects over-long values before the CHECK runs (string_data_right_truncation).
        expect_sqlstate(db, _INSERT_ORDER, params, "22001")
    else:
        expect_sqlstate(db, _INSERT_ORDER, params, CHECK_VIOLATION, "ck_orders_currency_format")


def test_zero_total_is_rejected(db: Connection) -> None:
    expect_sqlstate(
        db,
        _INSERT_ORDER,
        {"tenant_id": ACME, "customer_id": ACME_CUSTOMER, "total_minor": 0, "currency": "EUR"},
        CHECK_VIOLATION,
        "ck_orders_total_positive",
    )


def test_negative_total_is_rejected(db: Connection) -> None:
    # A negative total also violates "refunded_minor BETWEEN 0 AND total_minor", and
    # PostgreSQL evaluates CHECK constraints in name order, so either name may be reported.
    with pytest.raises(DBAPIError) as excinfo:
        db.execute(
            text(_INSERT_ORDER),
            {"tenant_id": ACME, "customer_id": ACME_CUSTOMER, "total_minor": -5, "currency": "EUR"},
        )
    orig = excinfo.value.orig
    assert getattr(orig, "sqlstate", None) == CHECK_VIOLATION, orig
    constraint = getattr(getattr(orig, "diag", None), "constraint_name", None)
    assert constraint in {"ck_orders_total_positive", "ck_orders_refunded_within_total"}, orig


def test_order_with_customer_from_another_tenant_is_rejected(db: Connection) -> None:
    expect_sqlstate(
        db,
        _INSERT_ORDER,
        {
            "tenant_id": ACME,
            "customer_id": GLOBEX_CUSTOMER,
            "total_minor": 1000,
            "currency": "EUR",
        },
        FOREIGN_KEY_VIOLATION,
        "fk_orders_tenant_customer",
    )


def test_order_with_customer_from_same_tenant_is_accepted(db: Connection) -> None:
    result = db.execute(
        text(_INSERT_ORDER),
        {"tenant_id": ACME, "customer_id": ACME_CUSTOMER, "total_minor": 1000, "currency": "EUR"},
    )
    assert result.rowcount == 1


def test_refund_for_order_of_another_tenant_is_rejected(db: Connection) -> None:
    # The request belongs to GLOBEX, so only the order FK can fail.
    globex_request = _request_id(db, "globex", GLOBEX_ORDER)
    expect_sqlstate(
        db,
        "INSERT INTO refunds (tenant_id, order_id, amount_minor, currency, action_request_id) "
        "VALUES (:tenant_id, :order_id, 100, 'EUR', :request_id)",
        {"tenant_id": GLOBEX, "order_id": ACME_ORDER, "request_id": globex_request},
        FOREIGN_KEY_VIOLATION,
        "fk_refunds_tenant_order",
    )


_INSERT_POLICY = (
    "INSERT INTO policy_versions (tenant_id, version, status, document, sha256, published_at) "
    "VALUES (:tenant_id, 2, :status, CAST('{}' AS jsonb), repeat('a', 64), clock_timestamp())"
)


def test_second_published_policy_for_tenant_is_rejected(db: Connection) -> None:
    expect_sqlstate(
        db,
        _INSERT_POLICY,
        {"tenant_id": ACME, "status": "published"},
        UNIQUE_VIOLATION,
        "uq_policy_versions_one_published_per_tenant",
    )


def test_draft_policy_next_to_published_is_accepted(db: Connection) -> None:
    result = db.execute(text(_INSERT_POLICY), {"tenant_id": ACME, "status": "draft"})
    assert result.rowcount == 1


def test_revoked_policy_requires_revoked_at(db: Connection) -> None:
    expect_sqlstate(
        db,
        "UPDATE policy_versions SET status = 'revoked' WHERE tenant_id = :tenant_id",
        {"tenant_id": ACME},
        CHECK_VIOLATION,
        "ck_policy_versions_revoked_at",
    )


def test_duplicate_action_request_refund_is_rejected(db: Connection) -> None:
    insert = (
        "INSERT INTO refunds (tenant_id, order_id, amount_minor, currency, action_request_id) "
        "VALUES (:tenant_id, :order_id, 100, 'EUR', :action_request_id)"
    )
    params = {
        "tenant_id": ACME,
        "order_id": ACME_ORDER,
        "action_request_id": _request_id(db, "acme", ACME_ORDER),
    }
    db.execute(text(insert), params)
    expect_sqlstate(
        db,
        insert,
        params,
        UNIQUE_VIOLATION,
        "uq_refunds_action_request_id",
    )


def test_money_columns_are_bigint(db: Connection) -> None:
    rows = db.execute(
        text(
            "SELECT table_name, column_name, data_type FROM information_schema.columns "
            "WHERE table_schema = 'public' AND column_name LIKE '%minor'"
        )
    ).all()
    assert {(r[0], r[1]) for r in rows} == {
        ("orders", "total_minor"),
        ("orders", "refunded_minor"),
        ("refunds", "amount_minor"),
        ("action_requests", "cumulative_minor"),
    }
    assert {r[2] for r in rows} == {"bigint"}
