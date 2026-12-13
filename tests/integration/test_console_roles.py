"""Integration (owner-run): migration 0015, its grants and its triggers (TASK-041; ADR-004 §4).

- every grant of the schema `console`, for every grantee, and every grant of the three
  console roles in `public`: the complete expected sets, so anything extra or missing fails;
- behaviour: as `agentguard_console`, and as the real login `console_app` through the engine
  the console itself builds, every relation in `public` is refused (42501). This is also the
  proof that letting `agentguard.console.store` import `agentguard.db` gives the console no
  access to a core table;
- the triggers hold for every role and for the owner;
- upgrade, downgrade and upgrade on a non-empty database.
"""

import secrets
import uuid

import pytest
from sqlalchemy import Connection, Engine, create_engine, text

from agentguard.seed import apply_seed, seed_id
from tests.integration.dbutil import (
    CHECK_VIOLATION,
    CONSOLE,
    CONSOLE_ADMIN,
    CONSOLE_PURGE,
    CONSOLE_ROLES,
    EXECUTOR,
    FOREIGN_KEY_VIOLATION,
    GATEWAY,
    INSUFFICIENT_PRIVILEGE,
    UNIQUE_VIOLATION,
    downgrade,
    expect_sqlstate,
    migrate,
    set_local_role,
)

pytestmark = pytest.mark.integration

ACME = seed_id("acme/tenant")
GLOBEX = seed_id("globex/tenant")
TABLES = ("accounts", "sessions", "sign_in_throttle", "security_events")
A_HASH = "not-a-hash"  # the column has no format; nothing here verifies a password

_INSERT_ACCOUNT = (
    "INSERT INTO console.accounts (tenant_id, reviewer_id, login_name, password_hash) "
    "VALUES (:t, :r, :login, :hash) RETURNING id"
)
_INSERT_SESSION = (
    "INSERT INTO console.sessions (account_id, token_hash, kind, credential_generation, "
    "idle_expires_at, absolute_expires_at) VALUES (:a, :token, 'full', 1, "
    "clock_timestamp() + interval '30 minutes', clock_timestamp() + interval '8 hours') "
    "RETURNING id"
)
_INSERT_EVENT = (
    "INSERT INTO console.security_events (event_type, account_id, tenant_id, reason_code, "
    "correlation_id) VALUES ('test.event', :a, :t, 'TEST', gen_random_uuid())"
)


def _reviewer(connection: Connection, tenant_id: uuid.UUID = ACME) -> uuid.UUID:
    """A new reviewer without an account."""
    found: uuid.UUID = connection.execute(
        text("INSERT INTO reviewer_principals (tenant_id, name) VALUES (:t, :n) RETURNING id"),
        {"t": tenant_id, "n": f"r-{uuid.uuid4().hex[:12]}"},
    ).scalar_one()
    return found


def _account(connection: Connection, login: str | None = None) -> uuid.UUID:
    found: uuid.UUID = connection.execute(
        text(_INSERT_ACCOUNT),
        {
            "t": ACME,
            "r": _reviewer(connection),
            "login": login or f"u-{uuid.uuid4().hex[:12]}",
            "hash": A_HASH,
        },
    ).scalar_one()
    return found


def _session(connection: Connection, account_id: uuid.UUID) -> uuid.UUID:
    found: uuid.UUID = connection.execute(
        text(_INSERT_SESSION), {"a": account_id, "token": secrets.token_hex(32)}
    ).scalar_one()
    return found


def _refused(
    connection: Connection,
    sql: str,
    params: dict[str, object] | None = None,
    sqlstate: str = INSUFFICIENT_PRIVILEGE,
    constraint: str | None = None,
) -> None:
    """`expect_sqlstate` inside a savepoint, so a test can go on."""
    savepoint = connection.begin_nested()
    expect_sqlstate(connection, sql, params or {}, sqlstate, constraint)
    savepoint.rollback()


# --- the complete inventory ---------------------------------------------------------------

_ACCOUNT_COLUMNS = {
    "id",
    "tenant_id",
    "reviewer_id",
    "login_name",
    "status",
    "must_change_password",
    "initial_password_expires_at",
    "credential_generation",
    "created_at",
    "password_changed_at",
}  # every column but password_hash

_TABLE_GRANTS = {
    ("accounts", CONSOLE, "SELECT"),
    ("sessions", CONSOLE, "SELECT"),
    ("sessions", CONSOLE, "INSERT"),
    ("sign_in_throttle", CONSOLE, "SELECT"),
    ("sign_in_throttle", CONSOLE, "INSERT"),
    ("sign_in_throttle", CONSOLE, "UPDATE"),
    ("security_events", CONSOLE, "INSERT"),
    ("security_events_id_seq", CONSOLE, "USAGE"),
    ("accounts", CONSOLE_ADMIN, "INSERT"),
    ("sessions", CONSOLE_ADMIN, "DELETE"),
    ("sign_in_throttle", CONSOLE_ADMIN, "SELECT"),
    ("sign_in_throttle", CONSOLE_ADMIN, "UPDATE"),
    ("sign_in_throttle", CONSOLE_ADMIN, "DELETE"),
    ("sessions", CONSOLE_PURGE, "SELECT"),
    ("sessions", CONSOLE_PURGE, "DELETE"),
    ("sign_in_throttle", CONSOLE_PURGE, "SELECT"),
    ("sign_in_throttle", CONSOLE_PURGE, "DELETE"),
}
_COLUMN_GRANTS = (
    {
        ("accounts", column, CONSOLE, "UPDATE")
        for column in (
            "password_hash",
            "must_change_password",
            "initial_password_expires_at",
            "password_changed_at",
            "credential_generation",
        )
    }
    | {
        ("sessions", column, CONSOLE, "UPDATE")
        for column in ("idle_expires_at", "revoked_at", "revoke_reason")
    }
    | {
        ("accounts", column, GATEWAY, "SELECT")
        for column in (
            "id",
            "tenant_id",
            "reviewer_id",
            "status",
            "must_change_password",
            "credential_generation",
        )
    }
    | {
        ("sessions", column, GATEWAY, "SELECT")
        for column in (
            "id",
            "account_id",
            "token_hash",
            "kind",
            "credential_generation",
            "idle_expires_at",
            "absolute_expires_at",
            "revoked_at",
        )
    }
    | {("accounts", column, CONSOLE_ADMIN, "SELECT") for column in _ACCOUNT_COLUMNS}
    | {
        ("accounts", column, CONSOLE_ADMIN, "UPDATE")
        for column in (
            "status",
            "password_hash",
            "must_change_password",
            "initial_password_expires_at",
            "password_changed_at",
            "credential_generation",
        )
    }
    | {
        ("sessions", column, CONSOLE_ADMIN, "SELECT")
        for column in ("id", "account_id", "revoked_at")
    }
    | {("sessions", column, CONSOLE_ADMIN, "UPDATE") for column in ("revoked_at", "revoke_reason")}
)
_PUBLIC_GRANTS = {
    ("tenants", CONSOLE_ADMIN, "SELECT"),
    ("reviewer_principals", CONSOLE_ADMIN, "SELECT"),
    ("audit_events", CONSOLE_ADMIN, "INSERT"),
    ("audit_events_id_seq", CONSOLE_ADMIN, "USAGE"),
}

# Every grantee but the owner, PUBLIC and roles unknown to the tests included.
_TABLE_ACL = text(
    "SELECT c.relname, COALESCE(r.rolname, 'PUBLIC'), a.privilege_type "
    "FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
    "CROSS JOIN LATERAL aclexplode(c.relacl) a "
    "LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
    "WHERE n.nspname = :schema AND a.grantee <> c.relowner"
)
_COLUMN_ACL = text(
    "SELECT c.relname, att.attname, COALESCE(r.rolname, 'PUBLIC'), a.privilege_type "
    "FROM pg_catalog.pg_attribute att JOIN pg_catalog.pg_class c ON c.oid = att.attrelid "
    "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
    "CROSS JOIN LATERAL aclexplode(att.attacl) a "
    "LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
    "WHERE n.nspname = :schema AND a.grantee <> c.relowner"
)


def test_every_grant_of_the_schema_is_exactly_the_adrs(db: Connection) -> None:
    tables = db.execute(_TABLE_ACL, {"schema": "console"}).all()
    assert {tuple(row) for row in tables} == _TABLE_GRANTS
    columns = db.execute(_COLUMN_ACL, {"schema": "console"}).all()
    assert {tuple(row) for row in columns} == _COLUMN_GRANTS
    usage = db.execute(
        text(
            "SELECT COALESCE(r.rolname, 'PUBLIC'), a.privilege_type "
            "FROM pg_catalog.pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a "
            "LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
            "WHERE n.nspname = 'console' AND a.grantee <> n.nspowner"
        )
    ).all()
    assert {tuple(row) for row in usage} == {(role, "USAGE") for role in (GATEWAY, *CONSOLE_ROLES)}


def test_the_console_roles_grants_in_public_are_exactly_the_adrs(db: Connection) -> None:
    tables = db.execute(_TABLE_ACL, {"schema": "public"}).all()
    assert {tuple(row) for row in tables if row[1] in CONSOLE_ROLES} == _PUBLIC_GRANTS
    columns = db.execute(_COLUMN_ACL, {"schema": "public"}).all()
    assert [tuple(row) for row in columns if row[2] in CONSOLE_ROLES] == []


def test_the_roles_have_no_login_no_attribute_and_no_membership(db: Connection) -> None:
    rows = db.execute(
        text(
            "SELECT rolname, rolcanlogin, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, "
            "rolreplication FROM pg_catalog.pg_roles WHERE rolname = ANY(:roles)"
        ),
        {"roles": list(CONSOLE_ROLES)},
    ).all()
    assert {row[0] for row in rows} == set(CONSOLE_ROLES)
    for row in rows:
        assert tuple(row[1:]) == (False,) * 6, row[0]
    inherited = db.execute(
        text(
            "SELECT count(*) FROM pg_catalog.pg_auth_members a "
            "JOIN pg_catalog.pg_roles m ON m.oid = a.member WHERE m.rolname = ANY(:roles)"
        ),
        {"roles": list(CONSOLE_ROLES)},
    ).scalar_one()
    assert inherited == 0


def test_only_the_console_and_the_owner_read_a_password_hash(db: Connection) -> None:
    readers = db.execute(
        text(
            "SELECT rolname FROM pg_catalog.pg_roles WHERE NOT rolsuper "
            "AND rolname LIKE 'agentguard%' "
            "AND has_column_privilege(rolname, 'console.accounts', 'password_hash', 'SELECT')"
        )
    ).scalars()
    assert set(readers) == {CONSOLE}


# --- nothing in public --------------------------------------------------------------------


def _public_relations(connection: Connection) -> list[str]:
    found = connection.execute(
        text(
            "SELECT format('%I.%I', n.nspname, c.relname) FROM pg_catalog.pg_class c "
            "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f') ORDER BY 1"
        )
    ).scalars()
    return list(found)


def test_as_the_console_role_every_table_in_public_is_refused(db: Connection) -> None:
    relations = _public_relations(db)
    assert len(relations) >= 16  # the 15 core tables and alembic_version
    for role in (CONSOLE, CONSOLE_PURGE):
        for relation in relations:
            row = db.execute(
                text(
                    "SELECT has_table_privilege(:role, :rel, "
                    "'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'), "
                    "has_any_column_privilege(:role, :rel, 'SELECT, INSERT, UPDATE, REFERENCES')"
                ),
                {"role": role, "rel": relation},
            ).one()
            assert tuple(row) == (False, False), (role, relation)
    set_local_role(db, CONSOLE)
    for relation in relations:  # names from the catalogue, quoted by format('%I')
        _refused(db, f"SELECT 1 FROM {relation} LIMIT 1")  # noqa: S608
        _refused(db, f"INSERT INTO {relation} DEFAULT VALUES")
        _refused(db, f"DELETE FROM {relation}")  # noqa: S608


def test_the_consoles_own_engine_reaches_no_core_table(
    console_engine: Engine, module_engine: Engine
) -> None:
    with module_engine.connect() as connection:
        relations = _public_relations(connection)
    with console_engine.connect() as connection:
        login = connection.execute(text("SELECT session_user, current_user")).one()
        assert tuple(login) == ("console_app", "console_app")
        for relation in relations:
            _refused(connection, f"SELECT 1 FROM {relation} LIMIT 1")  # noqa: S608
        for role in ("agentguard_gateway", "agentguard_executor", CONSOLE_ADMIN, CONSOLE_PURGE):
            _refused(connection, f"SET LOCAL ROLE {role}")
        assert (
            connection.execute(text("SELECT count(*) FROM console.accounts")).scalar() is not None
        )


@pytest.mark.parametrize(
    ("role", "sql"),
    [
        # The console: no new account, no status, no identity column, no delete, no history.
        (CONSOLE, "INSERT INTO console.accounts DEFAULT VALUES"),
        (CONSOLE, "UPDATE console.accounts SET status = 'active'"),
        (CONSOLE, "UPDATE console.accounts SET reviewer_id = reviewer_id"),
        (CONSOLE, "DELETE FROM console.accounts"),
        (CONSOLE, "UPDATE console.sessions SET credential_generation = 9"),
        (CONSOLE, "UPDATE console.sessions SET absolute_expires_at = now()"),
        (CONSOLE, "DELETE FROM console.sessions"),
        (CONSOLE, "DELETE FROM console.sign_in_throttle"),
        (CONSOLE, "SELECT 1 FROM console.security_events"),
        (CONSOLE, "UPDATE console.security_events SET reason_code = 'X'"),
        # The gateway: six and eight columns, read only.
        (GATEWAY, "SELECT password_hash FROM console.accounts"),
        (GATEWAY, "SELECT login_name FROM console.accounts"),
        (GATEWAY, "UPDATE console.sessions SET revoked_at = now()"),
        (GATEWAY, "INSERT INTO console.sessions DEFAULT VALUES"),
        (GATEWAY, "SELECT 1 FROM console.sign_in_throttle"),
        (GATEWAY, "SELECT 1 FROM console.security_events"),
        # The executor: nothing at all.
        (EXECUTOR, "SELECT 1 FROM console.accounts"),
        (EXECUTOR, "SELECT 1 FROM console.sessions"),
        # The account CLI: never the hash back, no session token, no new session, no request.
        (CONSOLE_ADMIN, "SELECT password_hash FROM console.accounts"),
        (CONSOLE_ADMIN, "SELECT * FROM console.accounts"),
        (CONSOLE_ADMIN, "UPDATE console.accounts SET reviewer_id = reviewer_id"),
        (CONSOLE_ADMIN, "DELETE FROM console.accounts"),
        (CONSOLE_ADMIN, "SELECT token_hash FROM console.sessions"),
        (CONSOLE_ADMIN, "INSERT INTO console.sessions DEFAULT VALUES"),
        (CONSOLE_ADMIN, "SELECT 1 FROM console.security_events"),
        (CONSOLE_ADMIN, "SELECT 1 FROM audit_events"),
        (CONSOLE_ADMIN, "SELECT 1 FROM api_credentials"),
        (CONSOLE_ADMIN, "SELECT 1 FROM action_requests"),
        (CONSOLE_ADMIN, "SELECT 1 FROM approvals"),
        (CONSOLE_ADMIN, "UPDATE reviewer_principals SET status = status"),
        # The purge: two tables, read and delete.
        (CONSOLE_PURGE, "SELECT 1 FROM console.accounts"),
        (CONSOLE_PURGE, "DELETE FROM console.accounts"),
        (CONSOLE_PURGE, "UPDATE console.sessions SET revoked_at = now()"),
        (CONSOLE_PURGE, "UPDATE console.sign_in_throttle SET consecutive_failures = 0"),
        (CONSOLE_PURGE, "SELECT 1 FROM console.security_events"),
        (CONSOLE_PURGE, "DELETE FROM console.security_events"),
        (CONSOLE_PURGE, "SELECT 1 FROM audit_events"),
        (CONSOLE_PURGE, "INSERT INTO audit_events DEFAULT VALUES"),
    ],
)
def test_out_of_grant_statements_are_refused(db: Connection, role: str, sql: str) -> None:
    set_local_role(db, role)
    expect_sqlstate(db, sql, {}, INSUFFICIENT_PRIVILEGE)


def test_the_consoles_grants_are_enough_for_task_042(db: Connection) -> None:
    """The statements of a sign-in, a password change and a sign-out, as the console."""
    account = _account(db)
    set_local_role(db, CONSOLE)
    db.execute(
        text(
            "SELECT id, password_hash, status, credential_generation FROM console.accounts "
            "WHERE id = :a FOR UPDATE"
        ),
        {"a": account},
    ).one()
    session = _session(db, account)
    db.execute(text(_INSERT_EVENT), {"a": account, "t": ACME})
    db.execute(
        text(
            "INSERT INTO console.sign_in_throttle (kind, key_hash, consecutive_failures) "
            "VALUES ('account', :k, 1) ON CONFLICT (kind, key_hash) DO UPDATE SET "
            "consecutive_failures = console.sign_in_throttle.consecutive_failures + 1, "
            "updated_at = clock_timestamp()"
        ),
        {"k": secrets.token_hex(32)},
    )
    db.execute(
        text(
            "UPDATE console.accounts SET password_hash = :h, must_change_password = false, "
            "initial_password_expires_at = NULL, password_changed_at = clock_timestamp(), "
            "credential_generation = credential_generation + 1 WHERE id = :a"
        ),
        {"h": A_HASH, "a": account},
    )
    ended = db.execute(
        text(
            "UPDATE console.sessions SET revoked_at = clock_timestamp(), "
            "revoke_reason = 'PASSWORD_CHANGED' WHERE id = :s AND revoked_at IS NULL"
        ),
        {"s": session},
    )
    assert ended.rowcount == 1


def test_the_gateways_grants_are_enough_for_the_session_check(db: Connection) -> None:
    account = _account(db)
    _session(db, account)
    set_local_role(db, GATEWAY)
    row = db.execute(
        text(
            "SELECT a.tenant_id, a.reviewer_id, a.status, a.must_change_password, s.kind, "
            "s.idle_expires_at, s.absolute_expires_at, s.revoked_at, "
            "s.credential_generation = a.credential_generation AS current "
            "FROM console.sessions s JOIN console.accounts a ON a.id = s.account_id "
            "WHERE s.account_id = :a AND s.token_hash IS NOT NULL"
        ),
        {"a": account},
    ).one()
    assert (row.tenant_id, row.status, row.current) == (ACME, "active", True)


# --- constraints --------------------------------------------------------------------------


def test_one_account_per_reviewer_and_one_login_for_everybody(db: Connection) -> None:
    reviewer = _reviewer(db)
    values: dict[str, object] = {"t": ACME, "r": reviewer, "login": "one.login", "hash": A_HASH}
    db.execute(text(_INSERT_ACCOUNT), values)
    _refused(
        db,
        _INSERT_ACCOUNT,
        values | {"login": "other.login"},
        UNIQUE_VIOLATION,
        "uq_console_accounts_reviewer",
    )
    other = _reviewer(db, GLOBEX)
    taken = values | {"t": GLOBEX, "r": other}  # another tenant: the login is still taken
    _refused(db, _INSERT_ACCOUNT, taken, UNIQUE_VIOLATION, "uq_console_accounts_login_name")
    crossed = values | {"t": GLOBEX, "login": "crossed.login", "r": _reviewer(db)}
    _refused(db, _INSERT_ACCOUNT, crossed, FOREIGN_KEY_VIOLATION, "fk_console_accounts_reviewer")


@pytest.mark.parametrize(
    "login", ["", "ab", "a" * 65, "Alice", ".alice", "al ice", "alice\n", "alicé"], ids=repr
)
def test_a_bad_login_name_is_a_check_violation(db: Connection, login: str) -> None:
    values = {"t": ACME, "r": _reviewer(db), "login": login, "hash": A_HASH}
    _refused(db, _INSERT_ACCOUNT, values, CHECK_VIOLATION, "ck_console_accounts_login_name")


def test_defaults_of_an_account(db: Connection) -> None:
    row = db.execute(
        text("SELECT * FROM console.accounts WHERE id = :a"), {"a": _account(db)}
    ).one()
    assert (row.status, row.must_change_password, row.credential_generation) == ("active", True, 1)


# --- triggers: every role, the owner included ---------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        "id = gen_random_uuid()",
        "tenant_id = gen_random_uuid()",
        "reviewer_id = gen_random_uuid()",
        "login_name = 'another.login'",
    ],
)
def test_the_identity_of_an_account_never_changes(db: Connection, change: str) -> None:
    account = _account(db)
    _refused(
        db,
        f"UPDATE console.accounts SET {change} WHERE id = :a",  # noqa: S608 - literals above
        {"a": account},
        CHECK_VIOLATION,
        "console_accounts_immutable",
    )


@pytest.mark.parametrize("role", [None, CONSOLE, CONSOLE_ADMIN])
def test_the_generation_only_increases(db: Connection, role: str | None) -> None:
    account = _account(db)
    if role is not None:
        set_local_role(db, role)
    raise_it = text("UPDATE console.accounts SET credential_generation = :g WHERE id = :a")
    db.execute(raise_it, {"g": 5, "a": account})
    db.execute(raise_it, {"g": 5, "a": account})  # unchanged is allowed
    _refused(
        db,
        "UPDATE console.accounts SET credential_generation = 4 WHERE id = :a",
        {"a": account},
        CHECK_VIOLATION,
        "console_accounts_generation",
    )


def test_security_events_are_append_only_for_the_owner_too(db: Connection) -> None:
    db.execute(text(_INSERT_EVENT), {"a": _account(db), "t": ACME})
    for sql in (
        "UPDATE console.security_events SET reason_code = 'X'",
        "DELETE FROM console.security_events",
        "TRUNCATE console.security_events",
    ):
        _refused(db, sql, {}, CHECK_VIOLATION, "console_security_events_append_only")


# --- the round trip on a non-empty database -----------------------------------------------


def _console_objects(connection: Connection) -> tuple[int, int, int]:
    """(schemas, grants of the console roles in public, functions)"""
    row = connection.execute(
        text(
            "SELECT (SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname = 'console'), "
            "(SELECT count(*) FROM pg_catalog.pg_class c "
            " CROSS JOIN LATERAL aclexplode(c.relacl) a "
            " JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
            " WHERE c.relnamespace = 'public'::regnamespace AND r.rolname = ANY(:roles)), "
            "(SELECT count(*) FROM pg_catalog.pg_proc p "
            " JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace "
            " WHERE n.nspname = 'console')"
        ),
        {"roles": list(CONSOLE_ROLES)},
    ).one()
    return int(row[0]), int(row[1]), int(row[2])


def test_upgrade_downgrade_and_upgrade_on_a_non_empty_database(fresh_database_url: str) -> None:
    migrate(fresh_database_url, "0014_reservation_seq")
    engine = create_engine(fresh_database_url)
    try:
        with engine.begin() as connection:
            apply_seed(connection)
            assert _console_objects(connection) == (0, 0, 0)
            reviewers = connection.execute(
                text("SELECT count(*) FROM reviewer_principals")
            ).scalar_one()
            assert reviewers > 0

        migrate(fresh_database_url)
        with engine.begin() as connection:
            assert _console_objects(connection) == (1, len(_PUBLIC_GRANTS), 2)
            account = _account(connection)
            _session(connection, account)
            connection.execute(text(_INSERT_EVENT), {"a": account, "t": ACME})
            connection.execute(
                text(
                    "INSERT INTO audit_events (tenant_id, actor_type, actor_id, event_type, "
                    "payload) VALUES (:t, 'operator-cli', 'ops.alice', 'console_account.created', "
                    "jsonb_build_object('account_id', CAST(:a AS text), 'reviewer_id', "
                    "CAST(gen_random_uuid() AS text)))"
                ),
                {"t": ACME, "a": str(account)},
            )

        downgrade(fresh_database_url, "0014_reservation_seq")
        with engine.connect() as connection:
            assert _console_objects(connection) == (0, 0, 0)
            kept = connection.execute(
                text(
                    "SELECT count(*) FROM audit_events WHERE event_type = 'console_account.created'"
                )
            ).scalar_one()
            assert kept == 1  # append-only: the history stays

        migrate(fresh_database_url)
        with engine.begin() as connection:
            assert _console_objects(connection) == (1, len(_PUBLIC_GRANTS), 2)
            accounts = connection.execute(text("SELECT count(*) FROM console.accounts"))
            assert accounts.scalar_one() == 0
            _account(connection)
    finally:
        engine.dispose()
