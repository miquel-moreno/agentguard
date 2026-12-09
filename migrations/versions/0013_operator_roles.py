"""Least-privilege operator roles and the principal-name CHECK (TASK-020).

External audit 2026-12-08, gate C7 (finding M07), and a Tech Lead follow-up.

1. Two NOLOGIN group roles, created idempotently like 0003 (roles are cluster-wide):

   - `agentguard_auditor` (`python -m agentguard.cli.audit trace`): SELECT on exactly
     what the trace reads: `tenants` (the slug), `action_requests` (the request row),
     `approvals`, `execution_grants`, `refunds` (its rows) and `audit_events` (its
     events, by request or by correlation id). Nothing else.
   - `agentguard_key_admin` (`python -m agentguard.cli.keys issue | revoke`): SELECT on
     `tenants`, `agent_principals`, `reviewer_principals` (resolve the principal);
     on `api_credentials` column-level privileges only: INSERT of the six columns `issue`
     writes (`id`, `created_at` and `revoked_at` take their defaults), SELECT of every
     column except `key_hash` and `created_at` (`INSERT … RETURNING id`, `revoke`'s
     `UPDATE … WHERE key_prefix … RETURNING`, the existence check), UPDATE of
     `revoked_at` only; INSERT on `audit_events` and USAGE on its id sequence (the
     BIGSERIAL default calls nextval() with the inserting role's privileges). Nothing on
     orders, refunds, requests, grants, approvals or policies.

   Both also get USAGE on schema public, as the 0003 roles do. Each CLI connects as the
   migration owner and runs `SET LOCAL ROLE <role>` as the first statement of its
   transaction (`agentguard.persistence.roles`); a refused role ends the CLI with a fixed
   line before anything else runs. The owner must be able to `SET ROLE` to them (the
   Compose owner is the development superuser; a non-superuser owner needs membership
   with the SET option).

   Foreign keys are checked with the table owner's privileges and the only triggers on
   `api_credentials` and `audit_events` fire on UPDATE / DELETE / TRUNCATE of
   `audit_events` (0008), so nothing more is needed.

2. `ck_agent_principals_name_format` and `ck_reviewer_principals_name_format`:
   `name ~ '^<PRINCIPAL_NAME_PATTERN>$'`, the pattern of
   `agentguard.auth.principal.PRINCIPAL_NAME_PATTERN` (kept literal here: migrations
   never import application code; tests/unit/test_operator_roles_migration.py keeps both
   equal). Every seeded and test principal name complies, so the constraints are
   validated at once; an existing non-compliant row makes the upgrade fail (v0.1 is
   clean-install only, B05).

Downgrade: drops both constraints, revokes exactly what upgrade granted, in reverse
order, then drops each role unless another database still holds privileges for it
(roles are cluster-wide: the development database and other test databases share them).
In that case only this database's grants are gone and the role stays for the others.

Revision ID: 0013_operator_roles (at most 32 characters)
Revises: 0012_cumulative_minor
Create Date: 2026-12-09
"""

from collections.abc import Mapping, Sequence

from alembic import op

revision: str = "0013_operator_roles"
down_revision: str | None = "0012_cumulative_minor"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

AUDITOR = "agentguard_auditor"
KEY_ADMIN = "agentguard_key_admin"
ROLES = (AUDITOR, KEY_ADMIN)

# Literal statements; nothing is interpolated.
GRANTS: tuple[str, ...] = (
    # auditor: read what `audit trace` reads.
    "GRANT USAGE ON SCHEMA public TO agentguard_auditor",
    "GRANT SELECT ON TABLE tenants, action_requests, approvals, execution_grants, refunds, "
    "audit_events TO agentguard_auditor",
    # key admin: resolve the principal, issue and revoke credentials, audit both.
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
# Exactly the inverse, in reverse order.
REVOKES: tuple[str, ...] = tuple(
    statement.replace("GRANT ", "REVOKE ", 1).replace(" TO agentguard_", " FROM agentguard_")
    for statement in reversed(GRANTS)
)

# agentguard.auth.principal.PRINCIPAL_NAME_PATTERN, kept literal.
PRINCIPAL_NAME_PATTERN = "[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
NAME_CONSTRAINTS: Mapping[str, str] = {
    "agent_principals": "ck_agent_principals_name_format",
    "reviewer_principals": "ck_reviewer_principals_name_format",
}

_CREATE_ROLE_IF_ABSENT = """
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{role}') THEN
        CREATE ROLE {role} NOLOGIN;
    END IF;
EXCEPTION
    -- Another session created it between the check and CREATE ROLE.
    WHEN duplicate_object THEN NULL;
END
$$
"""

_DROP_ROLE_IF_UNUSED = """
DO $$
BEGIN
    DROP ROLE IF EXISTS {role};
EXCEPTION
    -- Another database still holds privileges for it: keep it for that database.
    WHEN dependent_objects_still_exist THEN
        RAISE NOTICE 'role % kept: another database still uses it', '{role}';
END
$$
"""


def _known(role: str) -> str:
    # Only the fixed role names above are ever interpolated.
    if role not in ROLES:
        raise ValueError("not an operator role of this migration")
    return role


def create_role_sql(role: str) -> str:
    return _CREATE_ROLE_IF_ABSENT.format(role=_known(role))


def drop_role_sql(role: str) -> str:
    return _DROP_ROLE_IF_UNUSED.format(role=_known(role))


def name_check_sql() -> str:
    return f"name ~ '^{PRINCIPAL_NAME_PATTERN}$'"


def upgrade() -> None:
    for role in ROLES:
        op.execute(create_role_sql(role))
    for statement in GRANTS:
        op.execute(statement)
    for table, constraint in NAME_CONSTRAINTS.items():
        op.create_check_constraint(constraint, table, name_check_sql())


def downgrade() -> None:
    for table, constraint in NAME_CONSTRAINTS.items():
        op.drop_constraint(constraint, table, type_="check")
    for statement in REVOKES:
        op.execute(statement)
    for role in reversed(ROLES):
        op.execute(drop_role_sql(role))
