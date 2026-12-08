"""Application database roles with least privilege.

Creates three NOLOGIN group roles (if absent) and grants each exactly the table and
column privileges it needs on the 0002 schema:

- agentguard_gateway: SELECT on every core table; INSERT on audit_events.
- agentguard_executor: SELECT on orders, policy_versions, customers;
  UPDATE (refunded_minor) on orders; INSERT on refunds and audit_events.
- agentguard_policy_admin: SELECT on policy_versions; UPDATE (status, revoked_at) on
  policy_versions; INSERT on audit_events.

All three get USAGE on schema public and on the audit_events id sequence (BIGSERIAL
defaults call nextval() with the inserting role's privileges). PUBLIC has every table
privilege revoked explicitly. Login users that inherit from these roles come in T-007.

Roles are cluster-wide objects shared by every database on the server (for example the
per-module test databases), so this migration creates them idempotently and its
downgrade only REVOKEs the grants made in this database. It never drops the roles:
doing so would fail, or strip privileges, wherever another database still uses them.

Runs as the migration owner (the Compose superuser acts as `migrator` in development).

Revision ID: 0003_app_roles
Revises: 0002_core_schema
Create Date: 2026-12-08
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0003_app_roles"
down_revision: str | None = "0002_core_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

GATEWAY = "agentguard_gateway"
EXECUTOR = "agentguard_executor"
POLICY_ADMIN = "agentguard_policy_admin"
ROLES = (GATEWAY, EXECUTOR, POLICY_ADMIN)
ALL_ROLES = ", ".join(ROLES)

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
)
ALL_TABLES = ", ".join(CORE_TABLES)
AUDIT_SEQUENCE = "audit_events_id_seq"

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


def upgrade() -> None:
    for role in ROLES:
        op.execute(_CREATE_ROLE_IF_ABSENT.format(role=role))

    op.execute(f"REVOKE ALL ON TABLE {ALL_TABLES} FROM PUBLIC")
    op.execute(f"REVOKE ALL ON SEQUENCE {AUDIT_SEQUENCE} FROM PUBLIC")
    op.execute(f"GRANT USAGE ON SCHEMA public TO {ALL_ROLES}")
    op.execute(f"GRANT USAGE ON SEQUENCE {AUDIT_SEQUENCE} TO {ALL_ROLES}")

    # gateway: read everything, append audit events. No UPDATE/DELETE anywhere yet.
    op.execute(f"GRANT SELECT ON TABLE {ALL_TABLES} TO {GATEWAY}")
    op.execute(f"GRANT INSERT ON TABLE audit_events TO {GATEWAY}")

    # executor: read what it re-checks, move the balance, record the refund and audit.
    op.execute(f"GRANT SELECT ON TABLE orders, policy_versions, customers TO {EXECUTOR}")
    op.execute(f"GRANT UPDATE (refunded_minor) ON TABLE orders TO {EXECUTOR}")
    op.execute(f"GRANT INSERT ON TABLE refunds, audit_events TO {EXECUTOR}")

    # policy_admin: change policy status only; content columns stay immutable.
    op.execute(f"GRANT SELECT ON TABLE policy_versions TO {POLICY_ADMIN}")
    op.execute(f"GRANT UPDATE (status, revoked_at) ON TABLE policy_versions TO {POLICY_ADMIN}")
    op.execute(f"GRANT INSERT ON TABLE audit_events TO {POLICY_ADMIN}")


def downgrade() -> None:
    # Revoking table privileges also revokes the column privileges on those tables.
    # The roles themselves are intentionally kept (see module docstring).
    op.execute(f"REVOKE ALL ON TABLE {ALL_TABLES} FROM {ALL_ROLES}")
    op.execute(f"REVOKE ALL ON SEQUENCE {AUDIT_SEQUENCE} FROM {ALL_ROLES}")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {ALL_ROLES}")
