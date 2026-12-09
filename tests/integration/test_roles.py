"""Integration: application roles and least-privilege grants (0003_app_roles, 0004-0007),
and the operator roles agentguard_auditor / agentguard_key_admin (0013, TASK-020).

Every behavioural check runs as the superuser with `SET LOCAL ROLE <app role>` inside a
transaction that is rolled back afterwards. Owner-run only.
"""

import uuid

import pytest
from sqlalchemy import Connection, func, select, table, text

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.tools import validate_tool_call
from agentguard.persistence.actions import submit_action
from agentguard.seed import seed_id
from tests.integration.dbutil import (
    APP_ROLES,
    AUDITOR,
    CORE_TABLES,
    EXECUTOR,
    GATEWAY,
    INSUFFICIENT_PRIVILEGE,
    KEY_ADMIN,
    OPERATOR_ROLES,
    POLICY_ADMIN,
    expect_sqlstate,
    set_local_role,
)

pytestmark = pytest.mark.integration

ACME = seed_id("acme/tenant")
ACME_ORDER = seed_id("acme/order-1")
ACME_AGENT = Principal(
    ACME, "acme", PrincipalType.AGENT, seed_id("acme/agent/support-bot"), "support-bot"
)
PARAMS = {"tenant_id": ACME, "order_id": ACME_ORDER}


@pytest.fixture
def params(db: Connection) -> dict[str, object]:
    """PARAMS plus a real action request id (refunds have an FK to action_requests since
    0006), created as the superuser inside the rolled-back test transaction."""
    call = validate_tool_call(
        "refund.create", 1, {"order_id": str(ACME_ORDER), "amount_minor": 100, "currency": "EUR"}
    )
    result = submit_action(db, ACME_AGENT, call, f"roles-{uuid.uuid4().hex}", uuid.uuid4())
    return {**PARAMS, "request_id": result.action.id}


# The complete expected privilege set: anything extra or missing fails the test.
# CORE_TABLES includes api_credentials, on which the gateway's SELECT is the only grant.
_EXPECTED_TABLE_GRANTS = (
    {(t, GATEWAY, "SELECT") for t in CORE_TABLES}
    | {
        ("audit_events", GATEWAY, "INSERT"),
        ("orders", EXECUTOR, "SELECT"),
        ("policy_versions", EXECUTOR, "SELECT"),
        ("customers", EXECUTOR, "SELECT"),
        ("refunds", EXECUTOR, "INSERT"),
        ("audit_events", EXECUTOR, "INSERT"),
        ("policy_versions", POLICY_ADMIN, "SELECT"),
        ("audit_events", POLICY_ADMIN, "INSERT"),
        # action_requests (0005); the gateway's SELECT comes from CORE_TABLES above.
        ("action_requests", GATEWAY, "INSERT"),
        ("action_requests", EXECUTOR, "SELECT"),
        ("action_requests", POLICY_ADMIN, "SELECT"),
        # execution_grants and refunds (0006); the gateway's SELECT comes from CORE_TABLES.
        ("execution_grants", GATEWAY, "INSERT"),
        ("execution_grants", EXECUTOR, "SELECT"),
        ("refunds", EXECUTOR, "SELECT"),
        # approvals (0007); the gateway's SELECT comes from CORE_TABLES.
        ("approvals", GATEWAY, "INSERT"),
        ("approvals", EXECUTOR, "SELECT"),
        ("approvals", POLICY_ADMIN, "SELECT"),
        # revocation (0009): resolve the tenant, lock and expire the grant.
        ("tenants", POLICY_ADMIN, "SELECT"),
        ("execution_grants", POLICY_ADMIN, "SELECT"),
        # T4 scope re-check (0011, TASK-015): the query of the T1 facts reads the scopes.
        ("agent_subject_scopes", EXECUTOR, "SELECT"),
        # The reservation order (0014, TASK-022): T1's insert draws the default.
        ("action_requests_reservation_seq", GATEWAY, "USAGE"),
    }
    | {("audit_events_id_seq", role, "USAGE") for role in APP_ROLES}
)
_EXPECTED_COLUMN_GRANTS = {
    ("orders", "refunded_minor", EXECUTOR, "UPDATE"),
    ("policy_versions", "status", POLICY_ADMIN, "UPDATE"),
    ("policy_versions", "revoked_at", POLICY_ADMIN, "UPDATE"),
    ("execution_grants", "status", GATEWAY, "UPDATE"),
    ("execution_grants", "status", EXECUTOR, "UPDATE"),
    ("execution_grants", "consumed_at", EXECUTOR, "UPDATE"),
    ("approvals", "status", GATEWAY, "UPDATE"),
    ("approvals", "reviewer_id", GATEWAY, "UPDATE"),
    ("approvals", "decided_at", GATEWAY, "UPDATE"),
    ("approvals", "status", POLICY_ADMIN, "UPDATE"),
    ("execution_grants", "status", POLICY_ADMIN, "UPDATE"),  # 0009
} | {
    ("action_requests", column, role, "UPDATE")
    for column in ("state", "updated_at")
    for role in APP_ROLES
}


def test_table_and_sequence_grants_are_exactly_as_specified(db: Connection) -> None:
    rows = db.execute(
        text(
            "SELECT c.relname, r.rolname, a.privilege_type "
            "FROM pg_catalog.pg_class c "
            "CROSS JOIN LATERAL aclexplode(c.relacl) a "
            "JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
            "WHERE c.relnamespace = 'public'::regnamespace AND r.rolname = ANY(:roles)"
        ),
        {"roles": list(APP_ROLES)},
    ).all()
    assert {(r[0], r[1], r[2]) for r in rows} == _EXPECTED_TABLE_GRANTS


def test_column_grants_are_exactly_as_specified(db: Connection) -> None:
    rows = db.execute(
        text(
            "SELECT c.relname, att.attname, r.rolname, a.privilege_type "
            "FROM pg_catalog.pg_attribute att "
            "JOIN pg_catalog.pg_class c ON c.oid = att.attrelid "
            "CROSS JOIN LATERAL aclexplode(att.attacl) a "
            "JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
            "WHERE c.relnamespace = 'public'::regnamespace AND r.rolname = ANY(:roles)"
        ),
        {"roles": list(APP_ROLES)},
    ).all()
    assert {(r[0], r[1], r[2], r[3]) for r in rows} == _EXPECTED_COLUMN_GRANTS


# The operator roles (0013, TASK-020): the complete expected set, anything extra or
# missing fails. On api_credentials key_admin holds column privileges only, so the
# table-level ACL keeps the gateway's SELECT as its only grant (test below).
_OPERATOR_TABLE_GRANTS = {
    (t, AUDITOR, "SELECT")
    for t in (
        "tenants",
        "action_requests",
        "approvals",
        "execution_grants",
        "refunds",
        "audit_events",
    )
} | {
    ("tenants", KEY_ADMIN, "SELECT"),
    ("agent_principals", KEY_ADMIN, "SELECT"),
    ("reviewer_principals", KEY_ADMIN, "SELECT"),
    ("audit_events", KEY_ADMIN, "INSERT"),
    ("audit_events_id_seq", KEY_ADMIN, "USAGE"),
}
_OPERATOR_COLUMN_GRANTS = (
    {
        ("api_credentials", column, KEY_ADMIN, "SELECT")
        for column in (
            "id",
            "tenant_id",
            "principal_type",
            "agent_id",
            "reviewer_id",
            "key_prefix",
            "revoked_at",
        )
    }
    | {
        ("api_credentials", column, KEY_ADMIN, "INSERT")
        for column in (
            "tenant_id",
            "principal_type",
            "agent_id",
            "reviewer_id",
            "key_prefix",
            "key_hash",
        )
    }
    | {("api_credentials", "revoked_at", KEY_ADMIN, "UPDATE")}
)


def test_operator_role_table_grants_are_exactly_as_specified(db: Connection) -> None:
    rows = db.execute(
        text(
            "SELECT c.relname, r.rolname, a.privilege_type "
            "FROM pg_catalog.pg_class c "
            "CROSS JOIN LATERAL aclexplode(c.relacl) a "
            "JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
            "WHERE c.relnamespace = 'public'::regnamespace AND r.rolname = ANY(:roles)"
        ),
        {"roles": list(OPERATOR_ROLES)},
    ).all()
    assert {(r[0], r[1], r[2]) for r in rows} == _OPERATOR_TABLE_GRANTS


def test_operator_role_column_grants_are_exactly_as_specified(db: Connection) -> None:
    rows = db.execute(
        text(
            "SELECT c.relname, att.attname, r.rolname, a.privilege_type "
            "FROM pg_catalog.pg_attribute att "
            "JOIN pg_catalog.pg_class c ON c.oid = att.attrelid "
            "CROSS JOIN LATERAL aclexplode(att.attacl) a "
            "JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
            "WHERE c.relnamespace = 'public'::regnamespace AND r.rolname = ANY(:roles)"
        ),
        {"roles": list(OPERATOR_ROLES)},
    ).all()
    assert {(r[0], r[1], r[2], r[3]) for r in rows} == _OPERATOR_COLUMN_GRANTS


def test_operator_roles_have_schema_usage_only(db: Connection) -> None:
    rows = db.execute(
        text(
            "SELECT r.rolname, a.privilege_type FROM pg_catalog.pg_namespace n "
            "CROSS JOIN LATERAL aclexplode(n.nspacl) a "
            "JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
            "WHERE n.nspname = 'public' AND r.rolname = ANY(:roles)"
        ),
        {"roles": list(OPERATOR_ROLES)},
    ).all()
    assert {(r[0], r[1]) for r in rows} == {(role, "USAGE") for role in OPERATOR_ROLES}


def test_public_has_no_privileges_on_core_tables(db: Connection) -> None:
    rows = db.execute(
        text(
            "SELECT c.relname FROM pg_catalog.pg_class c "
            "CROSS JOIN LATERAL aclexplode(c.relacl) a "
            "WHERE a.grantee = 0 AND c.relnamespace = 'public'::regnamespace "
            "AND c.relname = ANY(:tables)"
        ),
        {"tables": [*CORE_TABLES, "audit_events_id_seq"]},
    ).all()
    assert rows == []


def test_api_credentials_grants_only_gateway_select(db: Connection) -> None:
    # Every grantee except the owner, including PUBLIC (grantee 0) and non-app roles.
    rows = db.execute(
        text(
            "SELECT COALESCE(r.rolname, 'PUBLIC'), a.privilege_type "
            "FROM pg_catalog.pg_class c "
            "CROSS JOIN LATERAL aclexplode(c.relacl) a "
            "LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
            "WHERE c.oid = 'public.api_credentials'::regclass AND a.grantee <> c.relowner"
        )
    ).all()
    assert {(r[0], r[1]) for r in rows} == {(GATEWAY, "SELECT")}


def test_app_roles_exist_without_login_or_elevated_attributes(db: Connection) -> None:
    rows = db.execute(
        text(
            "SELECT rolname, rolcanlogin, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls "
            "FROM pg_catalog.pg_roles WHERE rolname = ANY(:roles)"
        ),
        {"roles": list(APP_ROLES)},
    ).all()
    assert {r[0] for r in rows} == set(APP_ROLES)
    for row in rows:
        assert tuple(row[1:]) == (False, False, False, False, False), row[0]


_INSERT_AUDIT = (
    "INSERT INTO audit_events (tenant_id, actor_type, actor_id, event_type, payload) "
    "VALUES (:tenant_id, 'test', 'privilege-test', 'test.event', CAST('{}' AS jsonb))"
)
_INSERT_REFUND = (
    "INSERT INTO refunds (tenant_id, order_id, amount_minor, currency, action_request_id) "
    "VALUES (:tenant_id, :order_id, 100, 'EUR', :request_id)"
)
_UPDATE_REFUNDED = "UPDATE orders SET refunded_minor = refunded_minor + 100 WHERE id = :order_id"
_REVOKE_POLICY = (
    "UPDATE policy_versions SET status = 'revoked', revoked_at = clock_timestamp() "
    "WHERE tenant_id = :tenant_id AND status = 'published'"
)
# Privilege checks run before constraint checks, so placeholder values suffice.
_INSERT_CREDENTIAL = (
    "INSERT INTO api_credentials (tenant_id, principal_type, agent_id, key_prefix, key_hash) "
    "VALUES (:tenant_id, 'agent', gen_random_uuid(), 'privtest0000', repeat('0', 64))"
)

# (role, statement) pairs that must succeed and affect exactly one row.
_ALLOWED = [
    pytest.param(GATEWAY, _INSERT_AUDIT, id="gateway-insert-audit"),
    pytest.param(EXECUTOR, _UPDATE_REFUNDED, id="executor-update-refunded_minor"),
    pytest.param(EXECUTOR, _INSERT_REFUND, id="executor-insert-refund"),
    pytest.param(EXECUTOR, _INSERT_AUDIT, id="executor-insert-audit"),
    pytest.param(EXECUTOR, "SELECT count(*) FROM refunds", id="executor-select-refunds"),
    pytest.param(
        EXECUTOR, "SELECT count(*) FROM execution_grants", id="executor-select-execution_grants"
    ),
    pytest.param(EXECUTOR, "SELECT count(*) FROM approvals", id="executor-select-approvals"),
    pytest.param(
        EXECUTOR,
        "SELECT count(*) FROM agent_subject_scopes",
        id="executor-select-agent_subject_scopes",  # 0011 (TASK-015)
    ),
    pytest.param(
        POLICY_ADMIN, "SELECT count(*) FROM approvals", id="policy_admin-select-approvals"
    ),
    pytest.param(POLICY_ADMIN, _REVOKE_POLICY, id="policy_admin-update-status"),
    pytest.param(POLICY_ADMIN, _INSERT_AUDIT, id="policy_admin-insert-audit"),
    # revocation (0009)
    pytest.param(
        POLICY_ADMIN,
        "SELECT count(*) FROM tenants WHERE id = :tenant_id",
        id="policy_admin-select-tenants",
    ),
    pytest.param(
        POLICY_ADMIN,
        "SELECT count(*) FROM execution_grants",
        id="policy_admin-select-execution_grants",
    ),
]

# (role, statement) pairs that must fail with insufficient_privilege.
_DENIED = [
    pytest.param(GATEWAY, _UPDATE_REFUNDED, id="gateway-update-orders"),
    pytest.param(GATEWAY, "UPDATE orders SET total_minor = 1", id="gateway-update-orders-total"),
    pytest.param(GATEWAY, _INSERT_REFUND, id="gateway-insert-refunds"),
    pytest.param(
        GATEWAY, "UPDATE audit_events SET event_type = 'tampered'", id="gateway-update-audit"
    ),
    pytest.param(GATEWAY, "DELETE FROM audit_events", id="gateway-delete-audit"),
    pytest.param(GATEWAY, _REVOKE_POLICY, id="gateway-update-policy"),
    pytest.param(
        EXECUTOR,
        "UPDATE orders SET total_minor = total_minor + 1 WHERE id = :order_id",
        id="executor-update-orders-total",
    ),
    pytest.param(EXECUTOR, _REVOKE_POLICY, id="executor-update-policy"),
    pytest.param(EXECUTOR, "DELETE FROM refunds", id="executor-delete-refunds"),
    pytest.param(
        EXECUTOR, "UPDATE audit_events SET event_type = 'tampered'", id="executor-update-audit"
    ),
    pytest.param(EXECUTOR, "SELECT count(*) FROM audit_events", id="executor-select-audit"),
    pytest.param(
        POLICY_ADMIN,
        "UPDATE policy_versions SET document = CAST('{}' AS jsonb) WHERE tenant_id = :tenant_id",
        id="policy_admin-update-document",
    ),
    pytest.param(
        POLICY_ADMIN,
        "UPDATE policy_versions SET sha256 = repeat('0', 64) WHERE tenant_id = :tenant_id",
        id="policy_admin-update-sha256",
    ),
    pytest.param(
        POLICY_ADMIN,
        "INSERT INTO policy_versions (tenant_id, version, document, sha256) "
        "VALUES (:tenant_id, 9, CAST('{}' AS jsonb), repeat('0', 64))",
        id="policy_admin-insert-policy",
    ),
    pytest.param(POLICY_ADMIN, _UPDATE_REFUNDED, id="policy_admin-update-orders"),
    pytest.param(POLICY_ADMIN, "SELECT count(*) FROM orders", id="policy_admin-select-orders"),
    # api_credentials (0004): the gateway only reads; nobody else touches it.
    pytest.param(GATEWAY, _INSERT_CREDENTIAL, id="gateway-insert-api_credentials"),
    pytest.param(
        GATEWAY,
        "UPDATE api_credentials SET revoked_at = clock_timestamp()",
        id="gateway-update-api_credentials",
    ),
    pytest.param(GATEWAY, "DELETE FROM api_credentials", id="gateway-delete-api_credentials"),
    pytest.param(
        EXECUTOR, "SELECT count(*) FROM api_credentials", id="executor-select-api_credentials"
    ),
    pytest.param(EXECUTOR, _INSERT_CREDENTIAL, id="executor-insert-api_credentials"),
    pytest.param(
        POLICY_ADMIN,
        "SELECT count(*) FROM api_credentials",
        id="policy_admin-select-api_credentials",
    ),
    pytest.param(
        POLICY_ADMIN,
        "UPDATE api_credentials SET revoked_at = clock_timestamp()",
        id="policy_admin-update-api_credentials",
    ),
    # action_requests (0005): nobody deletes; only state/updated_at are updatable; only
    # the gateway inserts. Privileges are checked before any row is looked at.
    *(
        pytest.param(role, "DELETE FROM action_requests", id=f"{role}-delete-action_requests")
        for role in APP_ROLES
    ),
    *(
        pytest.param(role, sql, id=f"{role}-update-action_requests-{sql.split()[3]}")
        for role in APP_ROLES
        for sql in (
            "UPDATE action_requests SET args_canonical = '{}'",
            "UPDATE action_requests SET args_fingerprint = repeat('0', 64)",
            "UPDATE action_requests SET effect = 'allow'",
            "UPDATE action_requests SET policy_version_id = NULL",
            "UPDATE action_requests SET idempotency_key = 'other'",
        )
    ),
    *(
        pytest.param(
            role,
            "INSERT INTO action_requests (id) VALUES (gen_random_uuid())",
            id=f"{role}-insert-action_requests",
        )
        for role in (EXECUTOR, POLICY_ADMIN)
    ),
    # execution_grants (0006): only the gateway inserts; gateway may update status only,
    # executor status and consumed_at only; nobody deletes; policy_admin has no access.
    *(
        pytest.param(role, "DELETE FROM execution_grants", id=f"{role}-delete-execution_grants")
        for role in APP_ROLES
    ),
    pytest.param(
        EXECUTOR,
        "INSERT INTO execution_grants (tenant_id, action_request_id, fingerprint, status, "
        "expires_at) VALUES (:tenant_id, :request_id, repeat('0', 64), 'ISSUED', "
        "clock_timestamp() + interval '1 minute')",
        id="executor-insert-execution_grants",
    ),
    *(
        pytest.param(role, sql, id=f"{role}-update-execution_grants-{sql.split()[3]}")
        for role in (GATEWAY, EXECUTOR)
        for sql in (
            "UPDATE execution_grants SET fingerprint = repeat('0', 64)",
            "UPDATE execution_grants SET expires_at = clock_timestamp()",
            "UPDATE execution_grants SET action_request_id = gen_random_uuid()",
        )
    ),
    pytest.param(
        GATEWAY,
        "UPDATE execution_grants SET consumed_at = clock_timestamp()",
        id="gateway-update-execution_grants-consumed_at",
    ),
    # policy_admin (0009) may read grants and change their status only; never insert
    # one, never read or write refunds, orders or credentials.
    *(
        pytest.param(POLICY_ADMIN, sql, id=f"policy_admin-update-execution_grants-{sql.split()[3]}")
        for sql in (
            "UPDATE execution_grants SET consumed_at = clock_timestamp()",
            "UPDATE execution_grants SET expires_at = clock_timestamp()",
            "UPDATE execution_grants SET fingerprint = repeat('0', 64)",
        )
    ),
    pytest.param(
        POLICY_ADMIN,
        "INSERT INTO execution_grants (tenant_id, action_request_id, fingerprint, status, "
        "expires_at) VALUES (:tenant_id, :request_id, repeat('0', 64), 'ISSUED', "
        "clock_timestamp() + interval '1 minute')",
        id="policy_admin-insert-execution_grants",
    ),
    pytest.param(POLICY_ADMIN, _INSERT_REFUND, id="policy_admin-insert-refunds"),
    pytest.param(POLICY_ADMIN, "UPDATE tenants SET name = 'x'", id="policy_admin-update-tenants"),
    pytest.param(POLICY_ADMIN, "DELETE FROM tenants", id="policy_admin-delete-tenants"),
    pytest.param(POLICY_ADMIN, "SELECT count(*) FROM refunds", id="policy_admin-select-refunds"),
    # approvals (0007): nobody deletes; content columns are immutable for everyone; the
    # executor only reads; policy_admin may change status only; only the gateway inserts.
    *(
        pytest.param(role, "DELETE FROM approvals", id=f"{role}-delete-approvals")
        for role in APP_ROLES
    ),
    *(
        pytest.param(role, sql, id=f"{role}-update-approvals-{sql.split()[3]}")
        for role in APP_ROLES
        for sql in (
            "UPDATE approvals SET expires_at = clock_timestamp()",
            "UPDATE approvals SET action_request_id = gen_random_uuid()",
            "UPDATE approvals SET created_at = clock_timestamp()",
            "UPDATE approvals SET tenant_id = gen_random_uuid()",
        )
    ),
    *(
        pytest.param(EXECUTOR, sql, id=f"executor-update-approvals-{sql.split()[3]}")
        for sql in (
            "UPDATE approvals SET status = 'APPROVED'",
            "UPDATE approvals SET reviewer_id = NULL",
            "UPDATE approvals SET decided_at = NULL",
        )
    ),
    pytest.param(
        POLICY_ADMIN,
        "UPDATE approvals SET reviewer_id = NULL",
        id="policy_admin-update-approvals-reviewer_id",
    ),
    *(
        pytest.param(
            role,
            "INSERT INTO approvals (tenant_id, action_request_id, status, expires_at) "
            "VALUES (:tenant_id, :request_id, 'PENDING', clock_timestamp() + interval '1 hour')",
            id=f"{role}-insert-approvals",
        )
        for role in (EXECUTOR, POLICY_ADMIN)
    ),
]


@pytest.mark.parametrize(("role", "sql"), _ALLOWED)
def test_allowed_statement_succeeds(
    db: Connection, params: dict[str, object], role: str, sql: str
) -> None:
    set_local_role(db, role)

    result = db.execute(text(sql), params)

    assert result.rowcount == 1


@pytest.mark.parametrize(("role", "sql"), _DENIED)
def test_denied_statement_fails_with_insufficient_privilege(
    db: Connection, params: dict[str, object], role: str, sql: str
) -> None:
    set_local_role(db, role)

    expect_sqlstate(db, sql, params, INSUFFICIENT_PRIVILEGE)


@pytest.mark.parametrize("table_name", CORE_TABLES)
def test_gateway_can_select_every_core_table(db: Connection, table_name: str) -> None:
    set_local_role(db, GATEWAY)

    count = db.execute(select(func.count()).select_from(table(table_name))).scalar_one()

    assert count >= 0
