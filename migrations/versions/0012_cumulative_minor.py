"""Cumulative per-order amount recorded with each refund request (TASK-017).

External audit 2026-12-08, gate C4 (finding M01), Product Owner decision C4 = B: the
approval and deny thresholds of `refund.create` compare the order's cumulative amount
(refunded + in-flight requests + this one), computed by T1 under the order's advisory
lock. T1 records the amount the thresholds saw; T4 recomputes it under the order row
lock and fails the request (`CUMULATIVE_LIMIT_EXCEEDED`) if it grew beyond it.

1. `action_requests.cumulative_minor bigint NULL`: set at insert for `refund.create`
   (when a policy was evaluated), NULL otherwise. Historic rows keep NULL; T4 fails a
   `refund.create` request whose recorded value is NULL (fail closed).
2. `ck_action_requests_cumulative_minor`: NULL, or a positive value on a `refund.create`
   row. Every existing row is NULL, so the constraint is validated at once.
3. Immutability: the 0005/0006 guard trigger (`trg_action_requests_guard`) compares
   every column except `state` and `updated_at` between OLD and NEW (`to_jsonb`), so
   the new column is frozen for every role, the table owner included, without changing
   the trigger. No application role has an UPDATE privilege on it either: their UPDATE
   privileges on this table are column-level (`state`, `updated_at`).
4. Privileges: nothing is granted. The gateway's INSERT and SELECT and the executor's
   and policy admin's SELECT on `action_requests` are table-level (0005), so they
   already cover the new column; an extra column-level grant would be redundant.

Downgrade drops the constraint and the column (recorded values are lost).

Revision ID: 0012_cumulative_minor (at most 32 characters)
Revises: 0011_policy_lifecycle
Create Date: 2026-12-09
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0012_cumulative_minor"
down_revision: str | None = "0011_policy_lifecycle"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "action_requests"
COLUMN = "cumulative_minor"
CONSTRAINT = "ck_action_requests_cumulative_minor"
# Kept literal (migrations never import application code); it is
# agentguard.domain.tools.CUMULATIVE_AMOUNT_TOOL.
CUMULATIVE_TOOL = "refund.create"


def upgrade() -> None:
    op.add_column(TABLE, sa.Column(COLUMN, sa.BigInteger(), nullable=True))
    op.create_check_constraint(
        CONSTRAINT,
        TABLE,
        f"{COLUMN} IS NULL OR (tool_id = '{CUMULATIVE_TOOL}' AND {COLUMN} >= 1)",
    )


def downgrade() -> None:
    op.drop_constraint(CONSTRAINT, TABLE, type_="check")
    op.drop_column(TABLE, COLUMN)
