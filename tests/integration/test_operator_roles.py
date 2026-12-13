"""Integration (owner-run): the operator roles and the principal-name CHECK (0013,
TASK-020, external audit M07; Tech Lead follow-up 3).

I1 Each CLI runs under its role. The effective role is captured with a SQLAlchemy
   `before_cursor_execute` listener on the test's own engine (`_RoleProbe`): after the
   CLI's `SET LOCAL ROLE`, right before its first statement that is not a `SET`, the
   listener runs `SELECT current_user` on the same DBAPI connection, then one statement
   outside the role's grants inside a SAVEPOINT that it rolls back. No product code
   changes and no test hook: the CLI's transaction is untouched apart from that
   savepoint, and the probe runs after the CLI's own `SET TRANSACTION` (which must
   precede any query). A refused role on a real database (a service login that is not
   a member of the role) ends each CLI with the fixed line and exit 1.
I2 The CLIs work end to end under the new roles; the global invariants hold after.
I3 The CHECK constraints refuse non-conforming names (23514); every existing principal
   complies; downgrade removes the constraints and this database's operator grants, and
   upgrade restores them.
I4 (the stricter verifier) is the existing suites: `assert_global_invariants` traces
   every request of every tenant they touch.
"""

import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

import psycopg
import pytest
from sqlalchemy import Connection, Engine, create_engine, event, text

from agentguard.auth.keys import parse_key
from agentguard.auth.principal import PRINCIPAL_NAME_PATTERN
from agentguard.cli import accounts as accounts_cli
from agentguard.cli import audit as audit_cli
from agentguard.cli import keys as keys_cli
from agentguard.cli import reconcile as reconcile_cli
from agentguard.cli import revoke as revoke_cli
from agentguard.domain.actions import ActionState
from agentguard.persistence.roles import CLI_ROLES, ROLE_REFUSED_MESSAGE
from tests.integration.dbutil import (
    AUDITOR,
    CHECK_VIOLATION,
    CONSOLE_ADMIN,
    CONSOLE_PURGE,
    GATEWAY,
    INSUFFICIENT_PRIVILEGE,
    KEY_ADMIN,
    OPERATOR_ROLES,
    POLICY_ADMIN,
    downgrade,
    expect_sqlstate,
    migrate,
    set_local_role,
)
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import authorized, pending_approval, succeeded
from tests.integration.services import Tenant, make_reviewer, make_tenant, request_state

pytestmark = pytest.mark.integration

# One statement per role that its grants do not cover (a SELECT, so it is legal in the
# READ ONLY transactions of audit and reconcile too).
_OUT_OF_GRANT = {
    AUDITOR: "SELECT 1 FROM api_credentials LIMIT 1",
    KEY_ADMIN: "SELECT 1 FROM orders LIMIT 1",
    POLICY_ADMIN: "SELECT 1 FROM refunds LIMIT 1",
    GATEWAY: "SELECT 1 FROM alembic_version LIMIT 1",
    CONSOLE_ADMIN: "SELECT password_hash FROM console.accounts LIMIT 1",
    CONSOLE_PURGE: "SELECT id FROM console.accounts LIMIT 1",
}


@dataclass
class _RoleProbe:
    pending: str | None = None
    effective: list[tuple[str, str]] = field(default_factory=list)  # (set, current_user)
    denied: list[tuple[str, str | None]] = field(default_factory=list)  # (role, sqlstate)

    def before(self, _conn: Any, cursor: Any, statement: str, *_args: Any, **_kwargs: Any) -> None:
        if statement.startswith("SET LOCAL ROLE "):
            self.pending = statement.removeprefix("SET LOCAL ROLE ").strip()
            return
        if self.pending is None or statement.lstrip().upper().startswith("SET "):
            return
        role, self.pending = self.pending, None
        raw: psycopg.Connection[Any] = cursor.connection
        with raw.cursor() as probe:
            probe.execute("SELECT current_user")
            row = probe.fetchone()
            assert row is not None
            self.effective.append((role, str(row[0])))
            probe.execute("SAVEPOINT agentguard_role_probe")
            try:
                probe.execute(_OUT_OF_GRANT[role])
            except psycopg.Error as error:
                self.denied.append((role, error.sqlstate))
            else:
                self.denied.append((role, None))
            probe.execute("ROLLBACK TO SAVEPOINT agentguard_role_probe")
            probe.execute("RELEASE SAVEPOINT agentguard_role_probe")


@pytest.fixture
def role_probe(module_engine: Engine) -> Iterator[_RoleProbe]:
    probe = _RoleProbe()
    event.listen(module_engine, "before_cursor_execute", probe.before)
    try:
        yield probe
    finally:
        event.remove(module_engine, "before_cursor_execute", probe.before)


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=50_000)


def _assert_ran_as(probe: _RoleProbe, role: str) -> None:
    assert probe.effective, "the CLI ran no statement after its role switch"
    assert set(probe.effective) == {(role, role)}
    assert set(probe.denied) == {(role, INSUFFICIENT_PRIVILEGE)}


# --- role attributes ------------------------------------------------------------------------


def test_operator_roles_exist_without_login_or_elevated_attributes(db: Connection) -> None:
    rows = db.execute(
        text(
            "SELECT rolname, rolcanlogin, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, "
            "rolreplication FROM pg_catalog.pg_roles WHERE rolname = ANY(:roles)"
        ),
        {"roles": list(OPERATOR_ROLES)},
    ).all()
    assert {r[0] for r in rows} == set(OPERATOR_ROLES)
    for row in rows:
        assert tuple(row[1:]) == (False, False, False, False, False, False), row[0]


def test_the_cli_role_table_is_the_migrations() -> None:
    assert dict(CLI_ROLES) == {
        "audit": AUDITOR,
        "keys": KEY_ADMIN,
        "revoke": POLICY_ADMIN,
        "reconcile": GATEWAY,
        "accounts": CONSOLE_ADMIN,
        "accounts purge": CONSOLE_PURGE,
    }


# --- I1 + I2: every CLI under its role, end to end --------------------------------------------


def test_i1_audit_trace_runs_as_the_auditor(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    role_probe: _RoleProbe,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = succeeded(gateway_engine, executor_engine, tenant)
    argv = ["trace", "--tenant", tenant.slug, "--request", str(action.id)]
    assert audit_cli.main(argv, engine=module_engine) == audit_cli.EXIT_OK
    _assert_ran_as(role_probe, AUDITOR)
    capsys.readouterr()
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_i1_keys_issue_and_revoke_run_as_the_key_admin(
    module_engine: Engine,
    tenant: Tenant,
    role_probe: _RoleProbe,
    capsys: pytest.CaptureFixture[str],
) -> None:
    capsys.readouterr()
    argv = ["issue", "--tenant", tenant.slug, "--agent", tenant.agent.name]
    assert keys_cli.main(argv, engine=module_engine) == 0
    key = parse_key(capsys.readouterr().out.strip())
    _assert_ran_as(role_probe, KEY_ADMIN)

    role_probe.effective.clear()
    role_probe.denied.clear()
    assert keys_cli.main(["revoke", "--prefix", key.prefix], engine=module_engine) == 0
    _assert_ran_as(role_probe, KEY_ADMIN)
    capsys.readouterr()

    with module_engine.connect() as connection:
        revoked = connection.execute(
            text("SELECT revoked_at IS NOT NULL FROM api_credentials WHERE key_prefix = :p"),
            {"p": key.prefix},
        ).scalar_one()
        events = connection.execute(
            text(
                "SELECT event_type FROM audit_events WHERE tenant_id = :t "
                "AND event_type = ANY(:types) ORDER BY id"
            ),
            {"t": tenant.tenant_id, "types": [keys_cli.EVENT_ISSUED, keys_cli.EVENT_REVOKED]},
        ).scalars()
        event_types = list(events)
    assert revoked is True
    assert event_types == [keys_cli.EVENT_ISSUED, keys_cli.EVENT_REVOKED]
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_i1_revoke_action_runs_as_the_policy_admin(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    role_probe: _RoleProbe,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = pending_approval(gateway_engine, tenant)
    argv = [
        "action",
        "--tenant",
        tenant.slug,
        "--request",
        str(action.id),
        "--reason-code",
        "CUSTOMER_REQUEST",
        "--operator",
        "ops.alice",
    ]
    assert revoke_cli.main(argv, engine=module_engine) == revoke_cli.EXIT_OK
    _assert_ran_as(role_probe, POLICY_ADMIN)
    capsys.readouterr()
    with module_engine.connect() as connection:
        assert request_state(connection, action.id) is ActionState.REVOKED
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_i1_reconcile_runs_as_the_gateway(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    role_probe: _RoleProbe,
    capsys: pytest.CaptureFixture[str],
) -> None:
    authorized(gateway_engine, tenant)  # inside the grace period: not a candidate yet
    argv = ["run", "--tenant", tenant.slug]
    assert reconcile_cli.main(argv, engine=module_engine) == reconcile_cli.EXIT_OK
    _assert_ran_as(role_probe, GATEWAY)
    capsys.readouterr()
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


def test_i1_the_account_commands_run_as_their_two_roles(
    module_engine: Engine,
    tenant: Tenant,
    role_probe: _RoleProbe,
    capsys: pytest.CaptureFixture[str],
) -> None:
    make_reviewer(module_engine, tenant, "reviewer-roles")
    target = ["--tenant", tenant.slug, "--login", tenant.slug, "--operator", "ops.alice"]
    for argv, role in (
        (["create", *target, "--reviewer", "reviewer-roles"], CONSOLE_ADMIN),
        (["reset", *target], CONSOLE_ADMIN),
        (["disable", *target], CONSOLE_ADMIN),
        (["purge", "--dry-run"], CONSOLE_PURGE),
        (["purge"], CONSOLE_PURGE),
    ):
        role_probe.effective.clear()
        role_probe.denied.clear()
        assert accounts_cli.main(argv, engine=module_engine) == accounts_cli.EXIT_OK, argv[0]
        _assert_ran_as(role_probe, role)
    capsys.readouterr()
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I1: fail closed on a real database -------------------------------------------------------


def _refused(capsys: pytest.CaptureFixture[str], code: int) -> None:
    captured = capsys.readouterr()
    assert code == 1
    assert captured.err == ROLE_REFUSED_MESSAGE + "\n"
    assert captured.out == ""


def test_i1_a_login_that_may_not_take_the_role_is_refused_before_anything_runs(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    console_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """gateway_app is a member of agentguard_gateway only, executor_app of
    agentguard_executor only, console_app of agentguard_console only: SET ROLE to any
    other role is 42501."""
    action = pending_approval(gateway_engine, tenant)
    capsys.readouterr()
    with module_engine.connect() as connection:
        before = connection.execute(text("SELECT count(*) FROM audit_events")).scalar_one()

    trace = ["trace", "--tenant", tenant.slug, "--request", str(action.id)]
    _refused(capsys, audit_cli.main(trace, engine=gateway_engine))
    issue = ["issue", "--tenant", tenant.slug, "--agent", tenant.agent.name]
    _refused(capsys, keys_cli.main(issue, engine=gateway_engine))
    revoke = [
        "action",
        "--tenant",
        tenant.slug,
        "--request",
        str(action.id),
        "--reason-code",
        "CUSTOMER_REQUEST",
        "--operator",
        "ops.alice",
    ]
    _refused(capsys, revoke_cli.main(revoke, engine=gateway_engine))
    _refused(capsys, reconcile_cli.main(["run", "--tenant", tenant.slug], engine=executor_engine))
    target = ["--tenant", tenant.slug, "--login", "ops.console", "--operator", "ops.alice"]
    _refused(capsys, accounts_cli.main(["reset", *target], engine=gateway_engine))
    _refused(capsys, accounts_cli.main(["purge"], engine=gateway_engine))
    # Not even the console's own login may act as the account CLI.
    _refused(capsys, accounts_cli.main(["reset", *target], engine=console_engine))
    _refused(capsys, accounts_cli.main(["purge"], engine=console_engine))

    with module_engine.connect() as connection:
        after = connection.execute(text("SELECT count(*) FROM audit_events")).scalar_one()
        credentials = connection.execute(
            text("SELECT count(*) FROM api_credentials WHERE tenant_id = :t"),
            {"t": tenant.tenant_id},
        ).scalar_one()
        assert request_state(connection, action.id) is ActionState.PENDING_APPROVAL
    assert (after, credentials) == (before, 0)  # nothing was done
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I1: out-of-grant statements, role by role ------------------------------------------------

_VALUES: Mapping[str, object] = {"t": uuid.uuid4(), "p": "abcdefghijkl"}


@pytest.mark.parametrize(
    ("role", "sql"),
    [
        # the auditor reads six tables and writes nothing
        (AUDITOR, "SELECT 1 FROM orders"),
        (AUDITOR, "SELECT 1 FROM policy_versions"),
        (AUDITOR, "SELECT 1 FROM agent_principals"),
        (AUDITOR, "SELECT key_hash FROM api_credentials"),
        (
            AUDITOR,
            "INSERT INTO audit_events (tenant_id, actor_type, actor_id, event_type, payload) "
            "VALUES (:t, 'test', 'x', 'test.event', CAST('{}' AS jsonb))",
        ),
        (AUDITOR, "UPDATE action_requests SET state = state"),
        (AUDITOR, "UPDATE refunds SET amount_minor = amount_minor"),
        # the key admin: principals and credentials only, never the hash afterwards
        (KEY_ADMIN, "SELECT key_hash FROM api_credentials"),
        (KEY_ADMIN, "SELECT * FROM api_credentials"),
        (KEY_ADMIN, "UPDATE api_credentials SET key_hash = key_hash"),
        (KEY_ADMIN, "UPDATE api_credentials SET revoked_at = NULL, key_prefix = :p"),
        (KEY_ADMIN, "DELETE FROM api_credentials WHERE key_prefix = :p"),
        (KEY_ADMIN, "SELECT 1 FROM audit_events"),
        (KEY_ADMIN, "SELECT 1 FROM action_requests"),
        (KEY_ADMIN, "SELECT 1 FROM execution_grants"),
        (KEY_ADMIN, "SELECT 1 FROM approvals"),
        (KEY_ADMIN, "SELECT 1 FROM policy_versions"),
        (KEY_ADMIN, "SELECT 1 FROM refunds"),
        (KEY_ADMIN, "UPDATE orders SET refunded_minor = refunded_minor"),
        (KEY_ADMIN, "UPDATE agent_principals SET status = status"),
        (KEY_ADMIN, "INSERT INTO agent_principals (tenant_id, name) VALUES (:t, 'x')"),
    ],
)
def test_i1_out_of_grant_statements_are_insufficient_privilege(
    db: Connection, role: str, sql: str
) -> None:
    set_local_role(db, role)
    params = {name: value for name, value in _VALUES.items() if f":{name}" in sql}
    expect_sqlstate(db, sql, params, INSUFFICIENT_PRIVILEGE)


@pytest.mark.parametrize(
    ("role", "sql"),
    [
        (AUDITOR, "SELECT count(*) FROM tenants"),
        (AUDITOR, "SELECT count(*) FROM action_requests"),
        (AUDITOR, "SELECT count(*) FROM approvals"),
        (AUDITOR, "SELECT count(*) FROM execution_grants"),
        (AUDITOR, "SELECT count(*) FROM refunds"),
        (AUDITOR, "SELECT count(*) FROM audit_events"),
        (KEY_ADMIN, "SELECT count(*) FROM tenants"),
        (KEY_ADMIN, "SELECT count(*) FROM agent_principals"),
        (KEY_ADMIN, "SELECT count(*) FROM reviewer_principals"),
        (
            KEY_ADMIN,
            "SELECT count(id), count(tenant_id), count(principal_type), count(agent_id), "
            "count(reviewer_id), count(key_prefix), count(revoked_at) FROM api_credentials",
        ),
    ],
)
def test_i1_granted_statements_succeed(db: Connection, role: str, sql: str) -> None:
    set_local_role(db, role)
    db.execute(text(sql)).all()


# --- I3: principal names ----------------------------------------------------------------------

_CONSTRAINTS = {
    "agent_principals": "ck_agent_principals_name_format",
    "reviewer_principals": "ck_reviewer_principals_name_format",
}
# Literal statements per table: nothing is interpolated.
_INSERT_NAME = {
    "agent_principals": "INSERT INTO agent_principals (tenant_id, name) VALUES (:t, :name)",
    "reviewer_principals": "INSERT INTO reviewer_principals (tenant_id, name) VALUES (:t, :name)",
}
_RENAME_ALL = {
    "agent_principals": "UPDATE agent_principals SET name = 'no spaces allowed'",
    "reviewer_principals": "UPDATE reviewer_principals SET name = 'no spaces allowed'",
}
_COUNT_OFFENDING = {
    "agent_principals": "SELECT count(*) FROM agent_principals WHERE name !~ :pattern",
    "reviewer_principals": "SELECT count(*) FROM reviewer_principals WHERE name !~ :pattern",
}
_BAD_NAMES = ["", " lead", "trail ", "a b", "-lead", ".lead", "x" * 65, "ü", "a/b", "a;b", "a\nb"]


@pytest.mark.parametrize("name", _BAD_NAMES, ids=repr)
@pytest.mark.parametrize("table", sorted(_CONSTRAINTS))
def test_i3_a_non_conforming_name_is_a_check_violation(
    db: Connection, table: str, name: str
) -> None:
    tenant_id = db.execute(text("SELECT id FROM tenants ORDER BY slug LIMIT 1")).scalar_one()
    expect_sqlstate(
        db,
        _INSERT_NAME[table],
        {"t": tenant_id, "name": name},
        CHECK_VIOLATION,
        _CONSTRAINTS[table],
    )


@pytest.mark.parametrize("table", sorted(_CONSTRAINTS))
def test_i3_renaming_to_a_non_conforming_name_is_a_check_violation(
    db: Connection, table: str
) -> None:
    expect_sqlstate(db, _RENAME_ALL[table], {}, CHECK_VIOLATION, _CONSTRAINTS[table])


@pytest.mark.parametrize("name", ["a", "9", "support-bot", "reviewer.alice_2", "x" * 64])
@pytest.mark.parametrize("table", sorted(_CONSTRAINTS))
def test_i3_conforming_names_are_accepted(db: Connection, table: str, name: str) -> None:
    # A tenant of its own inside the rolled-back transaction: no (tenant, name) clash.
    tenant_id = uuid.uuid4()
    slug = f"t-{tenant_id.hex[:12]}"
    db.execute(
        text("INSERT INTO tenants (id, slug, name) VALUES (:t, :slug, :slug)"),
        {"t": tenant_id, "slug": slug},
    )
    db.execute(text(_INSERT_NAME[table]), {"t": tenant_id, "name": name})


def test_i3_every_existing_principal_complies_and_the_constraints_are_validated(
    db: Connection,
) -> None:
    pattern = f"^{PRINCIPAL_NAME_PATTERN}$"
    for table, constraint in _CONSTRAINTS.items():
        offending = db.execute(text(_COUNT_OFFENDING[table]), {"pattern": pattern}).scalar_one()
        assert offending == 0, table
        row = db.execute(
            text(
                "SELECT convalidated, pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint "
                "WHERE conname = :name AND conrelid = CAST(:table AS regclass)"
            ),
            {"name": constraint, "table": table},
        ).one()
        assert row[0] is True
        assert PRINCIPAL_NAME_PATTERN in row[1]


# --- downgrade / upgrade ----------------------------------------------------------------------

_OPERATOR_GRANTS_SQL = text(
    "SELECT c.relname, r.rolname, a.privilege_type FROM pg_catalog.pg_class c "
    "CROSS JOIN LATERAL aclexplode(c.relacl) a "
    "JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
    "WHERE c.relnamespace = 'public'::regnamespace AND r.rolname = ANY(:roles) "
    "UNION ALL "
    "SELECT c.relname || '.' || att.attname, r.rolname, a.privilege_type "
    "FROM pg_catalog.pg_attribute att JOIN pg_catalog.pg_class c ON c.oid = att.attrelid "
    "CROSS JOIN LATERAL aclexplode(att.attacl) a "
    "JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
    "WHERE c.relnamespace = 'public'::regnamespace AND r.rolname = ANY(:roles) "
    "UNION ALL "
    "SELECT n.nspname, r.rolname, a.privilege_type FROM pg_catalog.pg_namespace n "
    "CROSS JOIN LATERAL aclexplode(n.nspacl) a "
    "JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
    "WHERE n.nspname = 'public' AND r.rolname = ANY(:roles)"
)
_CONSTRAINTS_SQL = text("SELECT conname FROM pg_catalog.pg_constraint WHERE conname = ANY(:names)")


def test_downgrade_to_0012_removes_the_constraints_and_this_databases_operator_grants(
    fresh_database_url: str,
) -> None:
    """Roles are cluster-wide: the module database of this test file (and the development
    database) still hold grants for them, so the downgrade keeps the roles themselves
    (`dependent_objects_still_exist`, a NOTICE) and removes everything of this database."""
    engine = create_engine(fresh_database_url)
    roles = {"roles": list(OPERATOR_ROLES)}
    names = {"names": list(_CONSTRAINTS.values())}
    try:
        migrate(fresh_database_url)
        with engine.connect() as connection:
            at_head = set(connection.execute(_OPERATOR_GRANTS_SQL, roles).all())
            assert len(at_head) > 0
            assert set(connection.execute(_CONSTRAINTS_SQL, names).scalars()) == set(
                _CONSTRAINTS.values()
            )
        downgrade(fresh_database_url, "0012_cumulative_minor")
        with engine.connect() as connection:
            assert connection.execute(_OPERATOR_GRANTS_SQL, roles).all() == []
            assert connection.execute(_CONSTRAINTS_SQL, names).all() == []
        migrate(fresh_database_url)
        with engine.connect() as connection:
            assert set(connection.execute(_OPERATOR_GRANTS_SQL, roles).all()) == at_head
            assert set(connection.execute(_CONSTRAINTS_SQL, names).scalars()) == set(
                _CONSTRAINTS.values()
            )
    finally:
        engine.dispose()
