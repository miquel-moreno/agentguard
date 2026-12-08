"""Core v0.1 schema: identity, tools, policies, orders, refunds and audit.

Conventions:
- ids are UUID with server default gen_random_uuid() (audit_events uses BIGSERIAL);
- timestamps are timestamptz with default clock_timestamp() where a default applies;
- money is integer minor units (BIGINT) plus an ISO 4217-shaped CHAR(3) currency;
- tenant-owned rows expose UNIQUE (tenant_id, id) so children can use composite
  foreign keys that carry tenant_id, making cross-tenant references impossible.

Revision ID: 0002_core_schema
Revises: 0001_baseline
Create Date: 2026-12-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_core_schema"
down_revision: str | None = "0001_baseline"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TIMESTAMPTZ = sa.TIMESTAMP(timezone=True)
_CURRENCY_PATTERN = "'^[A-Z]{3}$'"


def _uuid_pk() -> sa.Column[object]:
    return sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()"))


def _tenant_fk_column() -> sa.Column[object]:
    return sa.Column("tenant_id", sa.Uuid(), nullable=False)


def _principal_table(name: str) -> None:
    op.create_table(
        name,
        _uuid_pk(),
        _tenant_fk_column(),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False, server_default=sa.text("'active'")),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name=f"fk_{name}_tenant"),
        sa.CheckConstraint("status IN ('active', 'disabled')", name=f"ck_{name}_status"),
        sa.UniqueConstraint("tenant_id", "name", name=f"uq_{name}_tenant_name"),
        sa.UniqueConstraint("tenant_id", "id", name=f"uq_{name}_tenant_id"),
    )


def upgrade() -> None:
    op.create_table(
        "tenants",
        _uuid_pk(),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.UniqueConstraint("slug", name="uq_tenants_slug"),
    )

    op.create_table(
        "customers",
        _uuid_pk(),
        _tenant_fk_column(),
        sa.Column("name", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name="fk_customers_tenant"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_customers_tenant_id"),
    )

    _principal_table("agent_principals")
    _principal_table("reviewer_principals")

    op.create_table(
        "agent_subject_scopes",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("agent_id", sa.Uuid(), nullable=False),
        sa.Column("customer_id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint(
            "tenant_id", "agent_id", "customer_id", name="pk_agent_subject_scopes"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "agent_id"],
            ["agent_principals.tenant_id", "agent_principals.id"],
            name="fk_agent_subject_scopes_agent",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "customer_id"],
            ["customers.tenant_id", "customers.id"],
            name="fk_agent_subject_scopes_customer",
        ),
    )

    op.create_table(
        "tool_definitions",
        sa.Column("tool_id", sa.Text(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("args_schema", postgresql.JSONB(), nullable=False),
        sa.PrimaryKeyConstraint("tool_id", "version", name="pk_tool_definitions"),
        sa.CheckConstraint("version >= 1", name="ck_tool_definitions_version_positive"),
    )

    # tool_id alone is not unique in tool_definitions (PK is tool_id + version), so no FK
    # to it is possible here; the permission covers every version of the tool.
    op.create_table(
        "reviewer_tool_permissions",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=False),
        sa.Column("tool_id", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint(
            "tenant_id", "reviewer_id", "tool_id", name="pk_reviewer_tool_permissions"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "reviewer_id"],
            ["reviewer_principals.tenant_id", "reviewer_principals.id"],
            name="fk_reviewer_tool_permissions_reviewer",
        ),
    )

    op.create_table(
        "policy_versions",
        _uuid_pk(),
        _tenant_fk_column(),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False, server_default=sa.text("'draft'")),
        sa.Column("document", postgresql.JSONB(), nullable=False),
        sa.Column("sha256", sa.CHAR(64), nullable=False),
        sa.Column("published_at", _TIMESTAMPTZ, nullable=True),
        sa.Column("revoked_at", _TIMESTAMPTZ, nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name="fk_policy_versions_tenant"),
        sa.CheckConstraint(
            "status IN ('draft', 'published', 'revoked')", name="ck_policy_versions_status"
        ),
        sa.CheckConstraint("version >= 1", name="ck_policy_versions_version_positive"),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_policy_versions_sha256_hex"),
        # A published or revoked policy must have been published; a revoked one records when.
        sa.CheckConstraint(
            "status = 'draft' OR published_at IS NOT NULL",
            name="ck_policy_versions_published_at",
        ),
        sa.CheckConstraint(
            "status <> 'revoked' OR revoked_at IS NOT NULL",
            name="ck_policy_versions_revoked_at",
        ),
        sa.UniqueConstraint("tenant_id", "version", name="uq_policy_versions_tenant_version"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_policy_versions_tenant_id"),
    )
    op.create_index(
        "uq_policy_versions_one_published_per_tenant",
        "policy_versions",
        ["tenant_id"],
        unique=True,
        postgresql_where=sa.text("status = 'published'"),
    )

    op.create_table(
        "orders",
        _uuid_pk(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("customer_id", sa.Uuid(), nullable=False),
        sa.Column("total_minor", sa.BigInteger(), nullable=False),
        sa.Column("refunded_minor", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("currency", sa.CHAR(3), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "customer_id"],
            ["customers.tenant_id", "customers.id"],
            name="fk_orders_tenant_customer",
        ),
        sa.CheckConstraint("total_minor > 0", name="ck_orders_total_positive"),
        sa.CheckConstraint(
            "refunded_minor BETWEEN 0 AND total_minor", name="ck_orders_refunded_within_total"
        ),
        sa.CheckConstraint(f"currency ~ {_CURRENCY_PATTERN}", name="ck_orders_currency_format"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_orders_tenant_id"),
    )
    op.create_index("ix_orders_tenant_customer", "orders", ["tenant_id", "customer_id"])

    # FK on action_request_id arrives with action_requests in T-007.
    op.create_table(
        "refunds",
        _uuid_pk(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("order_id", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.CHAR(3), nullable=False),
        sa.Column("action_request_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            _TIMESTAMPTZ,
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "order_id"],
            ["orders.tenant_id", "orders.id"],
            name="fk_refunds_tenant_order",
        ),
        sa.CheckConstraint("amount_minor > 0", name="ck_refunds_amount_positive"),
        sa.CheckConstraint(f"currency ~ {_CURRENCY_PATTERN}", name="ck_refunds_currency_format"),
        sa.UniqueConstraint("action_request_id", name="uq_refunds_action_request_id"),
    )
    op.create_index("ix_refunds_tenant_order", "refunds", ["tenant_id", "order_id"])

    op.create_table(
        "audit_events",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.Uuid(), nullable=True),
        sa.Column(
            "occurred_at",
            _TIMESTAMPTZ,
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.Column("actor_type", sa.Text(), nullable=False),
        sa.Column("actor_id", sa.Text(), nullable=False),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("correlation_id", sa.Uuid(), nullable=True),
        sa.Column(
            "payload", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name="fk_audit_events_tenant"),
    )
    op.create_index("ix_audit_events_tenant_id", "audit_events", ["tenant_id", "id"])
    op.create_index("ix_audit_events_correlation_id", "audit_events", ["correlation_id"])


def downgrade() -> None:
    # Reverse dependency order. Dropping audit_events also drops its owned sequence.
    for table in (
        "audit_events",
        "refunds",
        "orders",
        "policy_versions",
        "reviewer_tool_permissions",
        "tool_definitions",
        "agent_subject_scopes",
        "reviewer_principals",
        "agent_principals",
        "customers",
        "tenants",
    ):
        op.drop_table(table)
