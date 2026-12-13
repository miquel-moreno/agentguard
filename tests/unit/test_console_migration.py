"""Migration 0015 renders exactly ADR-004 §4 (and Amendment 3 for the purge role): tables,
constraints, triggers and grants (TASK-041). DB-free: the SQL constants only. What the
database does with them is covered by the owner-run tests/integration/test_console_accounts.py
and test_console_roles.py.
"""

import functools
import importlib.util
import re
from pathlib import Path
from types import ModuleType

from agentguard.domain import accounts
from agentguard.persistence.accounts import HARD_STOP_FAILURES

_VERSIONS = Path(__file__).resolve().parents[2] / "migrations/versions"
CONSOLE = "agentguard_console"
ADMIN = "agentguard_console_admin"
PURGE = "agentguard_console_purge"


@functools.cache
def _migration() -> ModuleType:
    """Migration 0015, loaded on first use (never at import)."""
    path = _VERSIONS / "0015_console.py"
    spec = importlib.util.spec_from_file_location("migration_0015", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


EXPECTED_GRANTS = {
    # The running console.
    "GRANT USAGE ON SCHEMA console TO agentguard_console",
    "GRANT SELECT ON TABLE console.accounts TO agentguard_console",
    "GRANT UPDATE (password_hash, must_change_password, initial_password_expires_at, "
    "password_changed_at, credential_generation) ON TABLE console.accounts TO agentguard_console",
    "GRANT SELECT, INSERT ON TABLE console.sessions TO agentguard_console",
    "GRANT UPDATE (idle_expires_at, revoked_at, revoke_reason) ON TABLE console.sessions "
    "TO agentguard_console",
    "GRANT SELECT, INSERT, UPDATE ON TABLE console.sign_in_throttle TO agentguard_console",
    "GRANT INSERT ON TABLE console.security_events TO agentguard_console",
    "GRANT USAGE ON SEQUENCE console.security_events_id_seq TO agentguard_console",
    # The gateway.
    "GRANT USAGE ON SCHEMA console TO agentguard_gateway",
    "GRANT SELECT (id, tenant_id, reviewer_id, status, must_change_password, "
    "credential_generation) ON TABLE console.accounts TO agentguard_gateway",
    "GRANT SELECT (id, account_id, token_hash, kind, credential_generation, idle_expires_at, "
    "absolute_expires_at, revoked_at) ON TABLE console.sessions TO agentguard_gateway",
    # The account CLI.
    "GRANT USAGE ON SCHEMA console TO agentguard_console_admin",
    "GRANT INSERT ON TABLE console.accounts TO agentguard_console_admin",
    "GRANT SELECT (id, tenant_id, reviewer_id, login_name, status, must_change_password, "
    "initial_password_expires_at, credential_generation, created_at, password_changed_at) "
    "ON TABLE console.accounts TO agentguard_console_admin",
    "GRANT UPDATE (status, password_hash, must_change_password, initial_password_expires_at, "
    "password_changed_at, credential_generation) ON TABLE console.accounts "
    "TO agentguard_console_admin",
    "GRANT SELECT (id, account_id, revoked_at) ON TABLE console.sessions "
    "TO agentguard_console_admin",
    "GRANT UPDATE (revoked_at, revoke_reason) ON TABLE console.sessions "
    "TO agentguard_console_admin",
    "GRANT DELETE ON TABLE console.sessions TO agentguard_console_admin",
    "GRANT SELECT, UPDATE, DELETE ON TABLE console.sign_in_throttle TO agentguard_console_admin",
    "GRANT USAGE ON SCHEMA public TO agentguard_console_admin",
    "GRANT SELECT ON TABLE public.tenants, public.reviewer_principals TO agentguard_console_admin",
    "GRANT INSERT ON TABLE public.audit_events TO agentguard_console_admin",
    "GRANT USAGE ON SEQUENCE public.audit_events_id_seq TO agentguard_console_admin",
    # The purge.
    "GRANT USAGE ON SCHEMA console TO agentguard_console_purge",
    "GRANT SELECT, DELETE ON TABLE console.sessions, console.sign_in_throttle "
    "TO agentguard_console_purge",
}


def test_revision_chain() -> None:
    migration = _migration()
    assert (migration.revision, migration.down_revision) == (
        "0015_console",
        "0014_reservation_seq",
    )
    assert len(migration.revision) <= 32


def test_the_three_roles() -> None:
    assert _migration().ROLES == (CONSOLE, ADMIN, PURGE)
    for role in _migration().ROLES:
        created = _migration().create_role_sql(role)
        assert f"CREATE ROLE {role} NOLOGIN" in created
        assert "WHEN duplicate_object THEN NULL" in created
        dropped = _migration().drop_role_sql(role)
        assert f"DROP ROLE IF EXISTS {role}" in dropped
        assert "WHEN dependent_objects_still_exist" in dropped


def test_the_grants_are_exactly_the_adrs() -> None:
    grants = _migration().GRANTS
    assert len(grants) == len(set(grants))
    assert set(grants) == EXPECTED_GRANTS
    assert set(grants) <= set(_migration().UPGRADE)


def _of(role: str) -> list[str]:
    return [grant for grant in _migration().GRANTS if grant.endswith(f" TO {role}")]


def test_the_console_and_the_purge_get_nothing_in_public() -> None:
    for role in (CONSOLE, PURGE):
        assert _of(role)
        assert [grant for grant in _of(role) if "public" in grant] == []


def test_only_the_console_role_can_read_the_password_hash() -> None:
    readers = set()
    for grant in _migration().GRANTS:
        on_accounts = "console.accounts" in grant and "SELECT" in grant
        columns = re.search(r"SELECT \(([^)]*)\)", grant)
        if on_accounts and (columns is None or "password_hash" in columns.group(1)):
            readers.add(grant.rsplit(" ", 1)[1])
    assert readers == {CONSOLE}


def test_the_purge_role_reaches_two_tables() -> None:
    tables = set(re.findall(r"console\.(\w+)", " ".join(_of(PURGE))))
    assert tables == {"sessions", "sign_in_throttle"}


def test_public_has_nothing_in_the_schema() -> None:
    revoked = [s for s in _migration().UPGRADE if s.endswith(" FROM PUBLIC")]
    assert revoked == [
        "REVOKE ALL ON SCHEMA console FROM PUBLIC",
        "REVOKE ALL ON ALL TABLES IN SCHEMA console FROM PUBLIC",
        "REVOKE ALL ON ALL SEQUENCES IN SCHEMA console FROM PUBLIC",
    ]
    assert not any("TO PUBLIC" in statement for statement in _migration().UPGRADE)


def _table(name: str) -> str:
    [sql] = [t for t in _migration().TABLES if f"CREATE TABLE console.{name} (" in t]
    return str(sql)


def test_the_tables_agree_with_the_domain() -> None:
    assert len(_migration().TABLES) == 4
    assert _migration().LOGIN_NAME_PATTERN == accounts.LOGIN_NAME_PATTERN
    assert f"login_name ~ '^{accounts.LOGIN_NAME_PATTERN}$'" in _table("accounts")

    def values(constraint: str, table: str) -> set[str]:
        found = re.search(rf"{constraint} CHECK \((.*?)\n?\s*\)(?:,|\n)", _table(table), re.S)
        assert found is not None, constraint
        return set(re.findall(r"'([^']+)'", found.group(1)))

    assert values("ck_console_accounts_status", "accounts") == set(accounts.AccountStatus)
    assert values("ck_console_sessions_kind", "sessions") == set(accounts.SessionKind)
    reasons = values("ck_console_sessions_revoke_reason", "sessions")
    assert reasons == set(accounts.SessionRevokeReason)
    kinds = values("ck_console_sign_in_throttle_kind", "sign_in_throttle")
    assert kinds == set(accounts.ThrottleKind)


def test_the_security_events_have_no_column_for_anything_typed() -> None:
    columns = re.findall(r"^    ([a-z_]+) ", _table("security_events"), re.M)
    assert columns == [
        "id",
        "occurred_at",
        "event_type",
        "account_id",
        "tenant_id",
        "reason_code",
        "correlation_id",
    ]


def test_the_triggers_hold_for_every_role() -> None:
    triggers = "\n".join(_migration().TRIGGERS)
    assert "BEFORE UPDATE ON console.accounts" in triggers
    assert "BEFORE UPDATE OR DELETE ON console.security_events" in triggers
    assert "BEFORE TRUNCATE ON console.security_events" in triggers
    assert "WHEN (" not in triggers  # unconditional: the owner too
    for function in _migration().FUNCTIONS:
        assert "SECURITY DEFINER" not in function
        assert "SET search_path = pg_catalog, pg_temp" in function
        assert "'check_violation'" in function


def test_the_downgrade_undoes_everything_without_cascade() -> None:
    downgrade = _migration().DOWNGRADE
    assert downgrade[-1] == "DROP SCHEMA console"
    assert not any("CASCADE" in statement for statement in downgrade)
    dropped = re.findall(r"DROP TABLE console\.(\w+)", "\n".join(downgrade))
    created = re.findall(r"CREATE TABLE console\.(\w+)", "\n".join(_migration().TABLES))
    assert dropped == created[::-1]  # references first
    functions = re.findall(r"DROP FUNCTION console\.(\w+)", "\n".join(downgrade))
    assert len(functions) == len(_migration().FUNCTIONS)
    # Every grant outside the schema is revoked: it would outlive the schema.
    outside = [grant for grant in _migration().GRANTS if "public" in grant]
    expected = [
        grant.replace("GRANT ", "REVOKE ", 1).replace(" TO ", " FROM ")
        for grant in reversed(outside)
    ]
    assert [s for s in downgrade if s.startswith("REVOKE")] == expected


def test_the_hard_stop_is_the_adrs() -> None:
    assert HARD_STOP_FAILURES == 100
    assert (accounts.SESSION_RETENTION_DAYS, accounts.THROTTLE_RETENTION_HOURS) == (7, 24)
    assert accounts.TEMPORARY_PASSWORD_LIFETIME_HOURS == 24
