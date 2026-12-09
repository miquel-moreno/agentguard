"""Monotonic reservation order of action requests (TASK-022).

Second external review 2026-12-09 (finding R06, with R01), decision C4 refined: the
contractual cumulative of a `refund.create` request counts the amounts of the
**earlier** requests on its order still in flight. "Earlier" was `(created_at, id)`,
which breaks clock ties by UUID and depends on the clock never stepping back. It is now
`action_requests.reservation_seq`, a number a database sequence assigns at the T1
insert, which T1 runs while it holds the order's exclusive advisory lock: on one order,
sequence order is T1 order.

1. Sequence `action_requests_reservation_seq`: bigint, starts at 1, `NO CYCLE`,
   `CACHE 1` (a per-session cache would hand out numbers out of call order, so a later
   `nextval()` could return a smaller number).
2. Column `action_requests.reservation_seq bigint`, nullable while it is backfilled.
3. Backfill of existing rows in the old order, `(created_at, id)`: clean install is the
   v0.1 contract (B05), but the migration also works on a non-empty database. The
   0005/0006/0010 guard trigger (`trg_action_requests_guard`) rejects any update of a
   column other than `state` / `updated_at` (and a same-state "transition"), for every
   role including the owner, so it is disabled for the one backfill statement and
   re-enabled right after, inside this migration's transaction (DDL is transactional:
   if anything fails, nothing of this remains). The sequence then continues after the
   highest backfilled number.
4. `NOT NULL`, default `nextval(...)`, the sequence owned by the column, and
   `uq_action_requests_reservation_seq UNIQUE`.
5. Immutable after insert: the same guard trigger compares every column except `state`
   and `updated_at` between OLD and NEW (`to_jsonb`), so the new column is frozen for
   every role and the owner without changing the trigger. No application role has an
   UPDATE privilege on it (their UPDATE privileges here are column-level).
6. Index `ix_action_requests_reservation (tenant_id, resource_id, tool_id,
   reservation_seq)`: the cumulative queries filter `tenant_id = :t AND resource_id =
   :order AND tool_id = :tool` (equalities) and, in T4, `reservation_seq <` the
   request's (a range on the last column); T1 uses the same three equalities. This also
   closes the pending "index for the cumulative query".
7. Privileges: the gateway inserts the rows, so it needs `USAGE` on the sequence for
   the default (`nextval`); nothing else is new. The gateway's INSERT and SELECT and the
   executor's, policy admin's and auditor's SELECT on `action_requests` are table-level,
   so they already cover the new column; a column-level grant would be redundant.

Downgrade drops the index, the constraint, the column (with its default) and the
sequence (recorded numbers are lost; the queries of the previous revision do not use
them).

Revision ID: 0014_reservation_seq (at most 32 characters)
Revises: 0013_operator_roles
Create Date: 2026-12-09
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0014_reservation_seq"
down_revision: str | None = "0013_operator_roles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "action_requests"
COLUMN = "reservation_seq"
SEQUENCE = "action_requests_reservation_seq"
UNIQUE = "uq_action_requests_reservation_seq"
INDEX = "ix_action_requests_reservation"
GUARD_TRIGGER = "trg_action_requests_guard"
GATEWAY = "agentguard_gateway"

# Every statement, in order (a unit test pins them; only the fixed names above are
# interpolated).
UPGRADE: tuple[str, ...] = (
    f"CREATE SEQUENCE {SEQUENCE} AS bigint START WITH 1 INCREMENT BY 1 MINVALUE 1 "
    "NO MAXVALUE NO CYCLE CACHE 1",
    f"ALTER TABLE {TABLE} ADD COLUMN {COLUMN} bigint",
    f"ALTER TABLE {TABLE} DISABLE TRIGGER {GUARD_TRIGGER}",
    # The backfill and the restart of the sequence are written out (no interpolation).
    "UPDATE action_requests r SET reservation_seq = o.seq FROM "
    "(SELECT id, row_number() OVER (ORDER BY created_at, id) AS seq FROM action_requests) o "
    "WHERE r.id = o.id",
    f"ALTER TABLE {TABLE} ENABLE TRIGGER {GUARD_TRIGGER}",
    "SELECT setval('action_requests_reservation_seq', "
    "COALESCE((SELECT max(reservation_seq) FROM action_requests), 0) + 1, false)",
    f"ALTER TABLE {TABLE} ALTER COLUMN {COLUMN} SET NOT NULL",
    f"ALTER TABLE {TABLE} ALTER COLUMN {COLUMN} SET DEFAULT nextval('{SEQUENCE}')",
    f"ALTER SEQUENCE {SEQUENCE} OWNED BY {TABLE}.{COLUMN}",
    f"ALTER TABLE {TABLE} ADD CONSTRAINT {UNIQUE} UNIQUE ({COLUMN})",
    f"CREATE INDEX {INDEX} ON {TABLE} (tenant_id, resource_id, tool_id, {COLUMN})",
    f"REVOKE ALL ON SEQUENCE {SEQUENCE} FROM PUBLIC",
    f"GRANT USAGE ON SEQUENCE {SEQUENCE} TO {GATEWAY}",
)

DOWNGRADE: tuple[str, ...] = (
    f"DROP INDEX {INDEX}",
    f"ALTER TABLE {TABLE} DROP CONSTRAINT {UNIQUE}",
    # Drops the default; the sequence is owned by the column and goes with it.
    f"ALTER TABLE {TABLE} DROP COLUMN {COLUMN}",
    f"DROP SEQUENCE IF EXISTS {SEQUENCE}",
)


def upgrade() -> None:
    for statement in UPGRADE:
        op.execute(statement)


def downgrade() -> None:
    for statement in DOWNGRADE:
        op.execute(statement)
