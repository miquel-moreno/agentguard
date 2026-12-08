"""Execution grants, refund -> request FK, EXECUTING -> EXPIRED (TASK-008).

`execution_grants`: one single-use grant per authorized request (ADR-002 T3/T4).

- `id` defaults to gen_random_uuid(); it is the only thing the gateway sends the
  executor;
- `fingerprint` is the request's `args_fingerprint` at issuance; the executor compares
  it, and the fingerprint it recomputes from the stored request, before any effect;
- UNIQUE (action_request_id): at most one grant per request, ever;
- composite FK (tenant_id, action_request_id) -> action_requests (tenant_id, id);
- CHECKs: status values, lower-case hex fingerprint, expires_at > issued_at,
  consumed_at set iff status = 'CONSUMED' (and not before issuance).

Trigger `trg_execution_grants_guard` (BEFORE UPDATE, binds the owner too): only `status`
and `consumed_at` may change, and only ISSUED -> CONSUMED | EXPIRED. A used or expired
grant can never be re-armed.

`refunds` gains the composite FK (tenant_id, action_request_id) -> action_requests, so a
refund always belongs to a request of its own tenant.

The action_requests guard function is replaced to add EXECUTING -> EXPIRED (the grant
expired before T4 committed). The decision/state CHECK needs no change: EXPIRED was
already reachable for `allow` and `require_approval`.

Privileges (nobody gets DELETE, PUBLIC gets nothing on execution_grants):
- agentguard_gateway: SELECT, INSERT, UPDATE (status) on execution_grants;
- agentguard_executor: SELECT, UPDATE (status, consumed_at) on execution_grants;
  SELECT on refunds.

Revision ID: 0006_execution_grants
Revises: 0005_action_requests
Create Date: 2026-12-08
"""

from collections.abc import Mapping, Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_execution_grants"
down_revision: str | None = "0005_action_requests"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

GATEWAY = "agentguard_gateway"
EXECUTOR = "agentguard_executor"
TABLE = "execution_grants"
GRANT_GUARD_FUNCTION = "execution_grants_guard"
REQUEST_GUARD_FUNCTION = "action_requests_guard"

GRANT_STATUSES = ("ISSUED", "CONSUMED", "EXPIRED")
GRANT_TRANSITIONS: dict[str, tuple[str, ...]] = {"ISSUED": ("CONSUMED", "EXPIRED")}

# Kept literal (migrations never import application code); tests/unit/test_action_domain.py
# checks it against agentguard.domain.actions.TRANSITIONS.
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "RECEIVED": ("DENIED", "PENDING_APPROVAL", "AUTHORIZED"),
    "PENDING_APPROVAL": ("AUTHORIZED", "REJECTED", "EXPIRED", "REVOKED"),
    "AUTHORIZED": ("EXECUTING", "EXPIRED", "REVOKED"),
    "EXECUTING": ("SUCCEEDED", "FAILED", "EXPIRED", "REVOKED", "UNKNOWN"),
    "UNKNOWN": ("SUCCEEDED", "FAILED", "EXPIRED"),
}
# The 0005 state machine, restored on downgrade.
TRANSITIONS_0005: dict[str, tuple[str, ...]] = {
    **TRANSITIONS,
    "EXECUTING": ("SUCCEEDED", "FAILED", "REVOKED", "UNKNOWN"),
}
INITIAL_STATE = {
    "deny": "DENIED",
    "require_approval": "PENDING_APPROVAL",
    "allow": "AUTHORIZED",
}

_TIMESTAMPTZ = sa.TIMESTAMP(timezone=True)


def _sql_list(values: Sequence[str]) -> str:
    # Only the fixed identifiers above are ever interpolated.
    return ", ".join(f"'{value}'" for value in values)


def _guard_function_sql(transitions: Mapping[str, Sequence[str]] = TRANSITIONS) -> str:
    """The action_requests guard of 0005 with the given state machine."""
    initial = "\n".join(
        f"            WHEN '{effect}' THEN '{state}'" for effect, state in INITIAL_STATE.items()
    )
    allowed = "\n".join(
        f"        WHEN '{source}' THEN NEW.state IN ({_sql_list(targets)})"
        for source, targets in transitions.items()
    )
    return f"""
CREATE OR REPLACE FUNCTION {REQUEST_GUARD_FUNCTION}() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state IS DISTINCT FROM (CASE NEW.effect
{initial}
        END) THEN
            RAISE EXCEPTION 'action_requests: initial state does not match the decision'
                USING ERRCODE = 'check_violation',
                      CONSTRAINT = 'action_requests_initial_state';
        END IF;
        RETURN NEW;
    END IF;

    IF (to_jsonb(NEW) - 'state' - 'updated_at')
        IS DISTINCT FROM (to_jsonb(OLD) - 'state' - 'updated_at') THEN
        RAISE EXCEPTION 'action_requests: only state and updated_at may change'
            USING ERRCODE = 'check_violation',
                  CONSTRAINT = 'action_requests_immutable';
    END IF;

    IF NOT COALESCE(CASE OLD.state
{allowed}
        ELSE false
    END, false) THEN
        RAISE EXCEPTION 'action_requests: illegal state transition'
            USING DETAIL = OLD.state || ' -> ' || NEW.state,
                  ERRCODE = 'check_violation',
                  CONSTRAINT = 'action_requests_state_transition';
    END IF;

    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END
$$
"""


def _grant_guard_function_sql() -> str:
    allowed = "\n".join(
        f"        WHEN '{source}' THEN NEW.status IN ({_sql_list(targets)})"
        for source, targets in GRANT_TRANSITIONS.items()
    )
    return f"""
CREATE FUNCTION {GRANT_GUARD_FUNCTION}() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF (to_jsonb(NEW) - 'status' - 'consumed_at')
        IS DISTINCT FROM (to_jsonb(OLD) - 'status' - 'consumed_at') THEN
        RAISE EXCEPTION 'execution_grants: only status and consumed_at may change'
            USING ERRCODE = 'check_violation',
                  CONSTRAINT = 'execution_grants_immutable';
    END IF;

    IF NOT COALESCE(CASE OLD.status
{allowed}
        ELSE false
    END, false) THEN
        RAISE EXCEPTION 'execution_grants: illegal status transition'
            USING DETAIL = OLD.status || ' -> ' || NEW.status,
                  ERRCODE = 'check_violation',
                  CONSTRAINT = 'execution_grants_status_transition';
    END IF;
    RETURN NEW;
END
$$
"""


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("action_request_id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint", sa.CHAR(64), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column(
            "issued_at", _TIMESTAMPTZ, nullable=False, server_default=sa.text("clock_timestamp()")
        ),
        sa.Column("expires_at", _TIMESTAMPTZ, nullable=False),
        sa.Column("consumed_at", _TIMESTAMPTZ, nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id", "action_request_id"],
            ["action_requests.tenant_id", "action_requests.id"],
            name="fk_execution_grants_request",
        ),
        sa.CheckConstraint(
            f"status IN ({_sql_list(GRANT_STATUSES)})", name="ck_execution_grants_status"
        ),
        sa.CheckConstraint(
            "fingerprint ~ '^[0-9a-f]{64}$'", name="ck_execution_grants_fingerprint_hex"
        ),
        sa.CheckConstraint("expires_at > issued_at", name="ck_execution_grants_expiry_order"),
        sa.CheckConstraint(
            "(status = 'CONSUMED') = (consumed_at IS NOT NULL)",
            name="ck_execution_grants_consumed_at",
        ),
        sa.CheckConstraint(
            "consumed_at IS NULL OR consumed_at >= issued_at",
            name="ck_execution_grants_consumed_after_issued",
        ),
        sa.UniqueConstraint("action_request_id", name="uq_execution_grants_action_request_id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_execution_grants_tenant_id"),
    )
    op.execute(_grant_guard_function_sql())
    op.execute(
        f"CREATE TRIGGER trg_execution_grants_guard BEFORE UPDATE ON {TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {GRANT_GUARD_FUNCTION}()"
    )

    op.create_foreign_key(
        "fk_refunds_tenant_request",
        "refunds",
        "action_requests",
        ["tenant_id", "action_request_id"],
        ["tenant_id", "id"],
    )

    op.execute(_guard_function_sql(TRANSITIONS))

    op.execute(f"REVOKE ALL ON TABLE {TABLE} FROM PUBLIC")
    op.execute(f"GRANT SELECT, INSERT ON TABLE {TABLE} TO {GATEWAY}")
    op.execute(f"GRANT UPDATE (status) ON TABLE {TABLE} TO {GATEWAY}")
    op.execute(f"GRANT SELECT ON TABLE {TABLE} TO {EXECUTOR}")
    op.execute(f"GRANT UPDATE (status, consumed_at) ON TABLE {TABLE} TO {EXECUTOR}")
    op.execute(f"GRANT SELECT ON TABLE refunds TO {EXECUTOR}")


def downgrade() -> None:
    # Literal (not formatted): only the fixed executor role is named.
    op.execute("REVOKE SELECT ON TABLE refunds FROM agentguard_executor")
    op.execute(_guard_function_sql(TRANSITIONS_0005))
    op.drop_constraint("fk_refunds_tenant_request", "refunds", type_="foreignkey")
    # Dropping the table drops its trigger, constraints, indexes and grants.
    op.drop_table(TABLE)
    op.execute(f"DROP FUNCTION {GRANT_GUARD_FUNCTION}()")
