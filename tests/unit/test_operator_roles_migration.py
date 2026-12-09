"""U1 (TASK-020, external audit M07): migration 0013 renders exactly the operator-role
grants, its downgrade is their exact inverse, its revision chain is correct, and the
principal-name CHECK renders the pattern shared with the code.

Expectations fixed by the Tech Lead before implementation; verified against the
migration's SQL constants, DB-free. The effective privileges are covered by the
owner-run tests/integration/test_operator_roles.py and test_roles.py.
"""

import functools
import importlib.util
import re
from pathlib import Path
from types import ModuleType

from agentguard.auth.principal import PRINCIPAL_NAME_PATTERN
from agentguard.seed import TENANTS

_VERSIONS = Path(__file__).resolve().parents[2] / "migrations/versions"


def _load(name: str) -> ModuleType:
    path = _VERSIONS / name
    spec = importlib.util.spec_from_file_location(f"migration_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@functools.cache
def _migration() -> ModuleType:
    """Migration 0013, loaded on first use (never at import)."""
    return _load("0013_operator_roles.py")


AUDITOR = "agentguard_auditor"
KEY_ADMIN = "agentguard_key_admin"

# What `audit trace` reads (agentguard.cli.audit): the tenant, the request, its approval,
# grant and refund rows and its events. SELECT only.
AUDITOR_GRANTS = (
    "GRANT USAGE ON SCHEMA public TO agentguard_auditor",
    "GRANT SELECT ON TABLE tenants, action_requests, approvals, execution_grants, refunds, "
    "audit_events TO agentguard_auditor",
)
# What `keys issue` and `keys revoke` need (agentguard.cli.keys): resolve the tenant and
# the principal, insert the credential (the columns the CLI writes), read back and revoke
# it (never the key hash), append the audit event.
KEY_ADMIN_GRANTS = (
    "GRANT USAGE ON SCHEMA public TO agentguard_key_admin",
    "GRANT SELECT ON TABLE tenants, agent_principals, reviewer_principals TO agentguard_key_admin",
    "GRANT SELECT (id, tenant_id, principal_type, agent_id, reviewer_id, key_prefix, revoked_at) "
    "ON TABLE api_credentials TO agentguard_key_admin",
    "GRANT INSERT (tenant_id, principal_type, agent_id, reviewer_id, key_prefix, key_hash) "
    "ON TABLE api_credentials TO agentguard_key_admin",
    "GRANT UPDATE (revoked_at) ON TABLE api_credentials TO agentguard_key_admin",
    "GRANT INSERT ON TABLE audit_events TO agentguard_key_admin",
    "GRANT USAGE ON SEQUENCE audit_events_id_seq TO agentguard_key_admin",
)


def test_revision_chain() -> None:
    assert (_migration().revision, _migration().down_revision) == (
        "0013_operator_roles",
        "0012_cumulative_minor",
    )
    assert len(_migration().revision) <= 32


def test_the_two_roles() -> None:
    assert (_migration().AUDITOR, _migration().KEY_ADMIN) == (AUDITOR, KEY_ADMIN)
    assert _migration().ROLES == (AUDITOR, KEY_ADMIN)


def test_the_grants_are_exactly_as_specified() -> None:
    assert _migration().GRANTS == AUDITOR_GRANTS + KEY_ADMIN_GRANTS


def test_nothing_is_granted_on_business_tables_to_the_key_admin() -> None:
    forbidden = (
        "orders",
        "refunds",
        "action_requests",
        "execution_grants",
        "approvals",
        "policy_versions",
    )
    for statement in KEY_ADMIN_GRANTS:
        tables = re.split(r"[ ,()]+", statement)
        assert not set(forbidden) & set(tables), statement


def test_the_auditor_only_ever_selects() -> None:
    for statement in AUDITOR_GRANTS:
        assert statement.startswith(("GRANT SELECT ", "GRANT USAGE ON SCHEMA ")), statement


def test_the_downgrade_revokes_exactly_what_was_granted_in_reverse_order() -> None:
    expected = tuple(
        statement.replace("GRANT ", "REVOKE ", 1).replace(" TO agentguard_", " FROM agentguard_")
        for statement in reversed(AUDITOR_GRANTS + KEY_ADMIN_GRANTS)
    )
    assert expected == _migration().REVOKES


def test_the_roles_are_created_idempotently_without_login() -> None:
    for role in (AUDITOR, KEY_ADMIN):
        sql = _migration().create_role_sql(role)
        assert f"CREATE ROLE {role} NOLOGIN" in sql
        assert f"WHERE rolname = '{role}'" in sql
        assert "WHEN duplicate_object THEN NULL" in sql


def test_the_downgrade_drops_the_roles_unless_another_database_still_uses_them() -> None:
    for role in (AUDITOR, KEY_ADMIN):
        sql = _migration().drop_role_sql(role)
        assert f"DROP ROLE IF EXISTS {role}" in sql
        # Roles are cluster-wide: another database (the dev database, another test
        # module's) may still hold grants to them; then only this database's grants go.
        assert "WHEN dependent_objects_still_exist" in sql


# --- principal names (follow-up 3) ---------------------------------------------------------


def test_the_constraint_renders_the_shared_pattern() -> None:
    assert _migration().PRINCIPAL_NAME_PATTERN == PRINCIPAL_NAME_PATTERN
    assert PRINCIPAL_NAME_PATTERN == "[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
    assert _migration().NAME_CONSTRAINTS == {
        "agent_principals": "ck_agent_principals_name_format",
        "reviewer_principals": "ck_reviewer_principals_name_format",
    }
    assert _migration().name_check_sql() == f"name ~ '^{PRINCIPAL_NAME_PATTERN}$'"


def test_every_seeded_principal_name_complies() -> None:
    names = [name for tenant in TENANTS for name in (tenant.agent_name, *tenant.reviewer_names)]
    assert names
    assert all(re.fullmatch(PRINCIPAL_NAME_PATTERN, name) for name in names)


def test_the_audit_validator_uses_the_shared_pattern() -> None:
    from agentguard.domain import audit

    assert audit._PRINCIPAL_NAME.pattern == PRINCIPAL_NAME_PATTERN
