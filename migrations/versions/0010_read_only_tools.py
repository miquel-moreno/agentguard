"""Read-only tools: `tool_definitions.read_only` and AUTHORIZED -> SUCCEEDED (TASK-013).

A read-only tool can have no effect, so its `allow` requests are served by the gateway
in its own transaction R (`agentguard.persistence.reads`): no execution grant, no
executor call. The policy decision (T1), the shared policy lock, the published-policy
re-check and one audit event per state change still apply.

- `tool_definitions.read_only BOOLEAN NOT NULL DEFAULT false`; existing rows are
  backfilled from `READ_ONLY_TOOLS` (`orders.read` v1 true, `refund.create` v1 false);
  the seed inserts the same values (`agentguard.seed.TOOLS`, unit-tested against the
  registry `agentguard.domain.tools.TOOL_SPECS`).
- The action_requests guard function is replaced. The state machine of 0006 is
  unchanged except for one conditional transition, `AUTHORIZED -> SUCCEEDED`, allowed
  only when the request's tool version is `read_only` **and** no execution grant exists
  for the request, both checked inside the trigger (pseudo-constraint
  `action_requests_read_only_success`, SQLSTATE 23514). Any other new transition is
  still rejected (`action_requests_state_transition`). The lookups run only on that
  transition, as the updating role: the gateway (the only code path that makes it) can
  read `tool_definitions` and `execution_grants`.

No privilege changes: the gateway already has SELECT on `tool_definitions` (0003),
which covers the new column.

Downgrade restores the 0006 guard function verbatim and drops the column. (A request
that already went AUTHORIZED -> SUCCEEDED stays as it is: rows are never rewritten.)

Revision ID: 0010_read_only_tools
Revises: 0009_policy_admin_revocation
Create Date: 2026-12-08
"""

from collections.abc import Mapping, Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010_read_only_tools"
down_revision: str | None = "0009_policy_admin_revocation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUEST_GUARD_FUNCTION = "action_requests_guard"

# Kept literal (migrations never import application code); tests/unit/test_read_only.py
# checks them against agentguard.domain.tools.TOOL_SPECS and
# agentguard.domain.actions.TRANSITIONS.
READ_ONLY_TOOLS: dict[tuple[str, int], bool] = {
    ("orders.read", 1): True,
    ("refund.create", 1): False,
}
# The 0006 state machine, unchanged: every transition any request may make.
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "RECEIVED": ("DENIED", "PENDING_APPROVAL", "AUTHORIZED"),
    "PENDING_APPROVAL": ("AUTHORIZED", "REJECTED", "EXPIRED", "REVOKED"),
    "AUTHORIZED": ("EXECUTING", "EXPIRED", "REVOKED"),
    "EXECUTING": ("SUCCEEDED", "FAILED", "EXPIRED", "REVOKED", "UNKNOWN"),
    "UNKNOWN": ("SUCCEEDED", "FAILED", "EXPIRED"),
}
# The one conditional transition: read-only tool, no grant.
READ_ONLY_TRANSITION: tuple[str, str] = ("AUTHORIZED", "SUCCEEDED")
INITIAL_STATE = {
    "deny": "DENIED",
    "require_approval": "PENDING_APPROVAL",
    "allow": "AUTHORIZED",
}


def _sql_list(values: Sequence[str]) -> str:
    # Only the fixed identifiers above are ever interpolated.
    return ", ".join(f"'{value}'" for value in values)


# A plain literal (nothing interpolated); the unit test checks it names
# READ_ONLY_TRANSITION. It ends in "ELS" so that the generic check below becomes ELSIF.
READ_ONLY_RULE_SQL = """
    IF OLD.state = 'AUTHORIZED' AND NEW.state = 'SUCCEEDED' THEN
        -- 0010: only a read-only tool's request, and only if it never got a grant.
        IF NOT EXISTS (
               SELECT 1 FROM public.tool_definitions t
               WHERE t.tool_id = NEW.tool_id AND t.version = NEW.tool_version
                 AND t.read_only)
           OR EXISTS (
               SELECT 1 FROM public.execution_grants g
               WHERE g.tenant_id = NEW.tenant_id AND g.action_request_id = NEW.id) THEN
            RAISE EXCEPTION 'action_requests: only a read-only tool without a grant'
                USING DETAIL = OLD.state || ' -> ' || NEW.state,
                      ERRCODE = 'check_violation',
                      CONSTRAINT = 'action_requests_read_only_success';
        END IF;
    ELS"""


def _guard_function_sql(
    transitions: Mapping[str, Sequence[str]] = TRANSITIONS, *, read_only_rule: bool = True
) -> str:
    """The action_requests guard of 0006, plus (by default) the 0010 read-only rule.

    `_guard_function_sql(read_only_rule=False)` is exactly the 0006 function (the
    downgrade target; unit-tested against 0006's own renderer).
    """
    initial = "\n".join(
        f"            WHEN '{effect}' THEN '{state}'" for effect, state in INITIAL_STATE.items()
    )
    allowed = "\n".join(
        f"        WHEN '{source}' THEN NEW.state IN ({_sql_list(targets)})"
        for source, targets in transitions.items()
    )
    # With the rule, the generic check becomes the ELSIF branch of the rule's IF.
    prefix = READ_ONLY_RULE_SQL if read_only_rule else "\n    "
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
{prefix}IF NOT COALESCE(CASE OLD.state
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


_TOOLS = sa.table(
    "tool_definitions",
    sa.column("tool_id", sa.Text()),
    sa.column("version", sa.Integer()),
    sa.column("read_only", sa.Boolean()),
)


def _backfill_statements() -> list[sa.Update]:
    """One UPDATE per tool version in READ_ONLY_TOOLS (rows the seed already inserted)."""
    return [
        _TOOLS.update()
        .where(_TOOLS.c.tool_id == tool_id, _TOOLS.c.version == version)
        .values(read_only=read_only)
        for (tool_id, version), read_only in READ_ONLY_TOOLS.items()
    ]


def upgrade() -> None:
    op.add_column(
        "tool_definitions",
        sa.Column("read_only", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    for statement in _backfill_statements():
        op.execute(statement)
    op.execute(_guard_function_sql())


def downgrade() -> None:
    op.execute(_guard_function_sql(read_only_rule=False))
    op.drop_column("tool_definitions", "read_only")
