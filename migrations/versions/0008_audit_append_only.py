"""Append-only audit trail and tracing indexes (TASK-010).

`audit_events` is the record an operator reconstructs a request's history from, so its
rows must never change or disappear. The application roles were only ever granted
INSERT (0003); these triggers add defence in depth that also binds the table owner (the
migration owner, who is not subject to privileges on its own table):

- `trg_audit_events_append_only`: BEFORE UPDATE OR DELETE, FOR EACH ROW;
- `trg_audit_events_no_truncate`: BEFORE TRUNCATE, FOR EACH STATEMENT;

both run `audit_events_append_only()`, which raises SQLSTATE 23514 (check_violation)
naming the pseudo-constraint `audit_events_append_only`.

Limits (see docs/THREAT_MODEL.md): a superuser or the owner can still disable or drop
the triggers (`ALTER TABLE … DISABLE TRIGGER`, `session_replication_role = replica`) or
the table. That is deliberate, visible DDL, not an accidental write; protection against a
malicious database administrator needs a hash chain or an external anchor (v0.2).

Indexes for the trace CLI (`python -m agentguard.cli.audit trace`):
- `ix_audit_events_tenant_request` on (tenant_id, (payload->>'request_id'), id);
- `ix_audit_events_tenant_correlation` on (tenant_id, correlation_id, id).
The 0002 index on (correlation_id) alone is kept.

Downgrade removes the triggers, the function and both indexes; no rows are touched.

Revision ID: 0008_audit_append_only
Revises: 0007_approvals
Create Date: 2026-12-08
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0008_audit_append_only"
down_revision: str | None = "0007_approvals"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "audit_events"
FUNCTION = "audit_events_append_only"
CONSTRAINT = "audit_events_append_only"
ROW_TRIGGER = "trg_audit_events_append_only"
TRUNCATE_TRIGGER = "trg_audit_events_no_truncate"
REQUEST_INDEX = "ix_audit_events_tenant_request"
CORRELATION_INDEX = "ix_audit_events_tenant_correlation"

# One function for both triggers: it never returns normally.
_FUNCTION_SQL = f"""
CREATE FUNCTION {FUNCTION}() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only'
        USING DETAIL = TG_OP || ' is not allowed on audit_events',
              ERRCODE = 'check_violation',
              CONSTRAINT = '{CONSTRAINT}';
    RETURN NULL;
END
$$
"""


def upgrade() -> None:
    op.execute(_FUNCTION_SQL)
    op.execute(
        f"CREATE TRIGGER {ROW_TRIGGER} BEFORE UPDATE OR DELETE ON {TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {FUNCTION}()"
    )
    op.execute(
        f"CREATE TRIGGER {TRUNCATE_TRIGGER} BEFORE TRUNCATE ON {TABLE} "
        f"FOR EACH STATEMENT EXECUTE FUNCTION {FUNCTION}()"
    )
    op.execute(f"CREATE INDEX {REQUEST_INDEX} ON {TABLE} (tenant_id, (payload->>'request_id'), id)")
    op.execute(f"CREATE INDEX {CORRELATION_INDEX} ON {TABLE} (tenant_id, correlation_id, id)")


def downgrade() -> None:
    op.execute(f"DROP INDEX {CORRELATION_INDEX}")
    op.execute(f"DROP INDEX {REQUEST_INDEX}")
    op.execute(f"DROP TRIGGER {TRUNCATE_TRIGGER} ON {TABLE}")
    op.execute(f"DROP TRIGGER {ROW_TRIGGER} ON {TABLE}")
    op.execute(f"DROP FUNCTION {FUNCTION}()")
