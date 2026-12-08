"""Human approvals for `require_approval` requests (TASK-009).

`approvals`: exactly one per `require_approval` request, created in T1 together with the
request (ADR-002). `expires_at` is the deadline for the *effect* to commit: T2 checks it
before approving, T3 caps the grant at it, and T4 re-checks it before the effect.

- `id` defaults to gen_random_uuid();
- UNIQUE (action_request_id): one approval per request, ever;
- composite FKs (tenant_id, action_request_id) -> action_requests and
  (tenant_id, reviewer_id) -> reviewer_principals, so an approval and its reviewer
  always belong to the request's tenant;
- CHECKs: status values; `expires_at > created_at`; `reviewer_id` and `decided_at`
  are set together, set for APPROVED/REJECTED, unset for PENDING/EXPIRED, and kept
  as they were for REVOKED (a revoked approval may have been approved first);
- no free-text columns: reviewers cannot attach notes or reasons.

Trigger `trg_approvals_guard` (BEFORE INSERT OR UPDATE; binds the owner too):
- INSERT: status must be PENDING and the request's effect `require_approval` (a
  missing request is rejected by the foreign key);
- UPDATE: only `status` may change, plus `reviewer_id`/`decided_at` on the single
  decision PENDING -> APPROVED | REJECTED; the status change must be one of
  PENDING -> APPROVED | REJECTED | EXPIRED | REVOKED and APPROVED -> REVOKED.
Violations raise SQLSTATE 23514 (check_violation) naming a pseudo-constraint.

Backfill: every PENDING_APPROVAL request without an approval (rows created before this
migration) gets one that is already expired (`expires_at = now()`), so it can never be
approved: pre-migration requests fail closed. The action_requests state machine already
allows PENDING_APPROVAL -> AUTHORIZED | REJECTED | EXPIRED | REVOKED (0005/0006).

Privileges (nobody gets DELETE, PUBLIC gets nothing):
- agentguard_gateway: SELECT, INSERT, UPDATE (status, reviewer_id, decided_at);
- agentguard_executor: SELECT only (it re-checks approvals in T4, never changes them);
- agentguard_policy_admin: SELECT, UPDATE (status) (revocation, T-012).

Revision ID: 0007_approvals
Revises: 0006_execution_grants
Create Date: 2026-12-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_approvals"
down_revision: str | None = "0006_execution_grants"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

GATEWAY = "agentguard_gateway"
EXECUTOR = "agentguard_executor"
POLICY_ADMIN = "agentguard_policy_admin"
TABLE = "approvals"
GUARD_FUNCTION = "approvals_guard"

# Kept literal (migrations never import application code); tests/unit/test_approvals_domain.py
# checks them against agentguard.domain.approvals.
STATUSES = ("PENDING", "APPROVED", "REJECTED", "EXPIRED", "REVOKED")
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "PENDING": ("APPROVED", "REJECTED", "EXPIRED", "REVOKED"),
    "APPROVED": ("REVOKED",),
}
DECIDED = ("APPROVED", "REJECTED")
UNDECIDED = ("PENDING", "EXPIRED")

_TIMESTAMPTZ = sa.TIMESTAMP(timezone=True)


def _sql_list(values: Sequence[str]) -> str:
    # Only the fixed identifiers above are ever interpolated.
    return ", ".join(f"'{value}'" for value in values)


def _guard_function_sql() -> str:
    allowed = "\n".join(
        f"        WHEN '{source}' THEN NEW.status IN ({_sql_list(targets)})"
        for source, targets in TRANSITIONS.items()
    )
    return f"""
CREATE FUNCTION {GUARD_FUNCTION}() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status IS DISTINCT FROM 'PENDING' THEN
            RAISE EXCEPTION 'approvals: an approval starts PENDING'
                USING ERRCODE = 'check_violation',
                      CONSTRAINT = 'approvals_initial_status';
        END IF;
        -- A missing request is left to fk_approvals_request.
        PERFORM 1 FROM public.action_requests r
            WHERE r.tenant_id = NEW.tenant_id AND r.id = NEW.action_request_id
              AND r.effect IS DISTINCT FROM 'require_approval';
        IF FOUND THEN
            RAISE EXCEPTION 'approvals: only a require_approval request has an approval'
                USING ERRCODE = 'check_violation',
                      CONSTRAINT = 'approvals_request_effect';
        END IF;
        RETURN NEW;
    END IF;

    IF (to_jsonb(NEW) - 'status' - 'reviewer_id' - 'decided_at')
        IS DISTINCT FROM (to_jsonb(OLD) - 'status' - 'reviewer_id' - 'decided_at')
       OR ((NEW.reviewer_id IS DISTINCT FROM OLD.reviewer_id
            OR NEW.decided_at IS DISTINCT FROM OLD.decided_at)
           AND NOT (OLD.status = 'PENDING' AND NEW.status IN ({_sql_list(DECIDED)}))) THEN
        RAISE EXCEPTION 'approvals: only status (and the decision) may change'
            USING ERRCODE = 'check_violation',
                  CONSTRAINT = 'approvals_immutable';
    END IF;

    IF NOT COALESCE(CASE OLD.status
{allowed}
        ELSE false
    END, false) THEN
        RAISE EXCEPTION 'approvals: illegal status transition'
            USING DETAIL = OLD.status || ' -> ' || NEW.status,
                  ERRCODE = 'check_violation',
                  CONSTRAINT = 'approvals_status_transition';
    END IF;
    RETURN NEW;
END
$$
"""


# Pre-migration PENDING_APPROVAL requests get an approval that is already expired.
# created_at is kept strictly before expires_at (CHECK) whatever the request's clock.
_BACKFILL = """
INSERT INTO approvals (tenant_id, action_request_id, status, created_at, expires_at)
SELECT r.tenant_id, r.id, 'PENDING', least(r.created_at, now() - interval '1 millisecond'), now()
FROM action_requests r
WHERE r.state = 'PENDING_APPROVAL'
  AND NOT EXISTS (SELECT 1 FROM approvals a WHERE a.action_request_id = r.id)
"""


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("action_request_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column(
            "created_at", _TIMESTAMPTZ, nullable=False, server_default=sa.text("clock_timestamp()")
        ),
        sa.Column("expires_at", _TIMESTAMPTZ, nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=True),
        sa.Column("decided_at", _TIMESTAMPTZ, nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id", "action_request_id"],
            ["action_requests.tenant_id", "action_requests.id"],
            name="fk_approvals_request",
        ),
        # MATCH SIMPLE (default): not checked while reviewer_id is NULL (undecided).
        sa.ForeignKeyConstraint(
            ["tenant_id", "reviewer_id"],
            ["reviewer_principals.tenant_id", "reviewer_principals.id"],
            name="fk_approvals_reviewer",
        ),
        sa.CheckConstraint(f"status IN ({_sql_list(STATUSES)})", name="ck_approvals_status"),
        sa.CheckConstraint("expires_at > created_at", name="ck_approvals_expiry_order"),
        sa.CheckConstraint(
            "(reviewer_id IS NULL) = (decided_at IS NULL)", name="ck_approvals_decision_pair"
        ),
        sa.CheckConstraint(
            f"(status NOT IN ({_sql_list(DECIDED)}) OR reviewer_id IS NOT NULL) "
            f"AND (status NOT IN ({_sql_list(UNDECIDED)}) OR reviewer_id IS NULL)",
            name="ck_approvals_decision_status",
        ),
        sa.CheckConstraint(
            "decided_at IS NULL OR decided_at >= created_at",
            name="ck_approvals_decided_after_created",
        ),
        sa.UniqueConstraint("action_request_id", name="uq_approvals_action_request_id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_approvals_tenant_id"),
    )
    # Reviewer queue: tenant, then keyset order (created_at, id).
    op.create_index("ix_approvals_tenant_created", TABLE, ["tenant_id", "created_at", "id"])

    op.execute(_guard_function_sql())
    op.execute(
        f"CREATE TRIGGER trg_approvals_guard BEFORE INSERT OR UPDATE ON {TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {GUARD_FUNCTION}()"
    )

    op.execute(_BACKFILL)

    op.execute(f"REVOKE ALL ON TABLE {TABLE} FROM PUBLIC")
    op.execute(f"GRANT SELECT, INSERT ON TABLE {TABLE} TO {GATEWAY}")
    op.execute(f"GRANT UPDATE (status, reviewer_id, decided_at) ON TABLE {TABLE} TO {GATEWAY}")
    op.execute(f"GRANT SELECT ON TABLE {TABLE} TO {EXECUTOR}, {POLICY_ADMIN}")
    op.execute(f"GRANT UPDATE (status) ON TABLE {TABLE} TO {POLICY_ADMIN}")


def downgrade() -> None:
    # Dropping the table drops its trigger, constraints, indexes and grants.
    op.drop_table(TABLE)
    op.execute(f"DROP FUNCTION {GUARD_FUNCTION}()")
