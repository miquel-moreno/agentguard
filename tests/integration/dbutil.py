"""Database helpers for integration tests (owner-run: need PostgreSQL via docker compose).

Each fresh database is created from the superuser URL in AGENTGUARD_ADMIN_DATABASE_URL
and dropped afterwards. Roles (and the service logins) are cluster-wide, so they outlive
the database by design.
"""

import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from agentguard.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]

GATEWAY = "agentguard_gateway"
EXECUTOR = "agentguard_executor"
POLICY_ADMIN = "agentguard_policy_admin"
APP_ROLES = (GATEWAY, EXECUTOR, POLICY_ADMIN)
# The operator CLIs' own roles (0013, TASK-020); revoke and reconcile use APP_ROLES ones.
AUDITOR = "agentguard_auditor"
KEY_ADMIN = "agentguard_key_admin"
OPERATOR_ROLES = (AUDITOR, KEY_ADMIN)
# The reviewer console's roles (0015, TASK-041).
CONSOLE = "agentguard_console"
CONSOLE_ADMIN = "agentguard_console_admin"
CONSOLE_PURGE = "agentguard_console_purge"
CONSOLE_ROLES = (CONSOLE, CONSOLE_ADMIN, CONSOLE_PURGE)
ALL_ROLES = (*APP_ROLES, *OPERATOR_ROLES, *CONSOLE_ROLES)

# Every application table at head: the 0002 core schema, api_credentials (0004),
# action_requests (0005), execution_grants (0006) and approvals (0007).
CORE_TABLES = (
    "tenants",
    "customers",
    "agent_principals",
    "reviewer_principals",
    "agent_subject_scopes",
    "tool_definitions",
    "reviewer_tool_permissions",
    "policy_versions",
    "orders",
    "refunds",
    "audit_events",
    "api_credentials",
    "action_requests",
    "execution_grants",
    "approvals",
)

# SQLSTATEs asserted by the tests.
CHECK_VIOLATION = "23514"
UNIQUE_VIOLATION = "23505"
FOREIGN_KEY_VIOLATION = "23503"
INSUFFICIENT_PRIVILEGE = "42501"


@contextmanager
def fresh_database() -> Iterator[str]:
    """Create an empty, uniquely named database; yield its URL; drop it afterwards."""
    server_url = make_url(Settings().admin_database_url)
    name = f"agentguard_test_{uuid.uuid4().hex[:12]}"
    admin = create_engine(server_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield server_url.set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def alembic_config(database_url: str) -> Config:
    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return config


def head_revision() -> str:
    head = ScriptDirectory.from_config(Config(str(REPO_ROOT / "alembic.ini"))).get_current_head()
    assert head is not None
    return head


def migrate(database_url: str, revision: str = "head") -> None:
    command.upgrade(alembic_config(database_url), revision)


def downgrade(database_url: str, revision: str) -> None:
    command.downgrade(alembic_config(database_url), revision)


def set_local_role(connection: Connection, role: str) -> None:
    """SET LOCAL ROLE for the current transaction; `role` must be a known constant."""
    assert role in ALL_ROLES
    connection.execute(text(f"SET LOCAL ROLE {role}"))


POLICY_LIFECYCLE_TRIGGER = "trg_policy_versions_immutable"


def tamper_published_policy(connection: Connection, sql: str, params: Mapping[str, object]) -> None:
    """Corrupt a published policy version outside the protocol, on purpose (superuser).

    Since 0011 (TASK-015) the lifecycle trigger rejects any content change of a
    published version, for every role including the owner. Tests that simulate such a
    corruption (F9, tampered hash or document) disable that trigger for this one
    statement inside the caller's own transaction and re-enable it before returning;
    the DDL is transactional, so the trigger is back for everyone when it commits or
    rolls back. Nothing else may use this.
    """
    connection.execute(
        text(f"ALTER TABLE policy_versions DISABLE TRIGGER {POLICY_LIFECYCLE_TRIGGER}")
    )
    connection.execute(text(sql), dict(params))
    connection.execute(
        text(f"ALTER TABLE policy_versions ENABLE TRIGGER {POLICY_LIFECYCLE_TRIGGER}")
    )


def expect_sqlstate(
    connection: Connection,
    sql: str,
    params: Mapping[str, object],
    sqlstate: str,
    constraint: str | None = None,
) -> None:
    """Execute `sql` and assert it fails with `sqlstate` (and `constraint`, if given)."""
    with pytest.raises(DBAPIError) as excinfo:
        connection.execute(text(sql), dict(params))
    orig = excinfo.value.orig
    assert getattr(orig, "sqlstate", None) == sqlstate, orig
    if constraint is not None:
        diag = getattr(orig, "diag", None)
        assert getattr(diag, "constraint_name", None) == constraint, orig
