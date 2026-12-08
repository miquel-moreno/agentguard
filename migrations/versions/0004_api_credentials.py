"""API credentials for agents and reviewers.

One row per issued API key. Only the public `key_prefix` (lookup handle) and
`key_hash` = sha256(full key) hex are stored; the plaintext key is never stored.

- exactly one of agent_id / reviewer_id is set, matching principal_type;
- composite FKs carry tenant_id, so a credential can only name a principal of its tenant;
- key_hash must be 64 lowercase hex chars; key_prefix must be 12 chars of [a-z0-9].

Privileges: agentguard_gateway gets SELECT only (it authenticates requests). No other
application role gets access, and PUBLIC has everything revoked. Issuing and revoking
keys is an operator action (`python -m agentguard.cli.keys`) that runs with the
migration owner's connection until login users arrive in T-007.

Revision ID: 0004_api_credentials
Revises: 0003_app_roles
Create Date: 2026-12-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_api_credentials"
down_revision: str | None = "0003_app_roles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

GATEWAY = "agentguard_gateway"
TABLE = "api_credentials"


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("principal_type", sa.Text(), nullable=False),
        sa.Column("agent_id", sa.Uuid(), nullable=True),
        sa.Column("reviewer_id", sa.Uuid(), nullable=True),
        sa.Column("key_prefix", sa.Text(), nullable=False),
        sa.Column("key_hash", sa.CHAR(64), nullable=False),
        sa.Column(
            "created_at",
            sa.TIMESTAMP(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.Column("revoked_at", sa.TIMESTAMP(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name="fk_api_credentials_tenant"),
        # MATCH SIMPLE (default): the FK whose principal column is NULL is not checked.
        sa.ForeignKeyConstraint(
            ["tenant_id", "agent_id"],
            ["agent_principals.tenant_id", "agent_principals.id"],
            name="fk_api_credentials_agent",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "reviewer_id"],
            ["reviewer_principals.tenant_id", "reviewer_principals.id"],
            name="fk_api_credentials_reviewer",
        ),
        sa.CheckConstraint(
            "principal_type IN ('agent', 'reviewer')", name="ck_api_credentials_principal_type"
        ),
        sa.CheckConstraint(
            "(principal_type = 'agent' AND agent_id IS NOT NULL AND reviewer_id IS NULL) OR "
            "(principal_type = 'reviewer' AND reviewer_id IS NOT NULL AND agent_id IS NULL)",
            name="ck_api_credentials_one_principal",
        ),
        sa.CheckConstraint("key_hash ~ '^[0-9a-f]{64}$'", name="ck_api_credentials_key_hash_hex"),
        sa.CheckConstraint(
            "key_prefix ~ '^[a-z0-9]{12}$'", name="ck_api_credentials_key_prefix_format"
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="ck_api_credentials_revoked_after_created",
        ),
        sa.UniqueConstraint("key_prefix", name="uq_api_credentials_key_prefix"),
    )
    op.create_index("ix_api_credentials_tenant_agent", TABLE, ["tenant_id", "agent_id"])
    op.create_index("ix_api_credentials_tenant_reviewer", TABLE, ["tenant_id", "reviewer_id"])

    op.execute(f"REVOKE ALL ON TABLE {TABLE} FROM PUBLIC")
    op.execute(f"GRANT SELECT ON TABLE {TABLE} TO {GATEWAY}")


def downgrade() -> None:
    # Dropping the table drops its indexes, constraints and grants.
    op.drop_table(TABLE)
