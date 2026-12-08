"""Privileges for the revocation CLI (TASK-012): `agentguard_policy_admin` gets the minimum.

`python -m agentguard.cli.revoke` connects as the migration owner and drops to
`agentguard_policy_admin` in every transaction (`SET LOCAL ROLE`). Before this migration
that role could already (0003, 0005, 0007):

- read `policy_versions` and update its `status` / `revoked_at`;
- read `action_requests` and update its `state` / `updated_at`;
- read `approvals` and update its `status`;
- insert `audit_events` (and use its id sequence).

Revocation additionally needs, and gets here, exactly:

- `SELECT` on `tenants`: resolve `--tenant <slug>` to the tenant id inside the
  revocation transaction, so every later statement is filtered by it;
- `SELECT` and `UPDATE (status)` on `execution_grants`: lock the grant of an `EXECUTING`
  request (`SELECT … FOR UPDATE` needs `UPDATE` on at least one column) and move it
  `ISSUED -> EXPIRED` in the same transaction that revokes the request, so a revoked
  request never keeps a usable grant. The grant guard trigger (0006) keeps every other
  column immutable and allows only `ISSUED -> CONSUMED | EXPIRED`.

Never granted: anything on `refunds`, `orders` writes, `api_credentials`, `DELETE`
anywhere. The trigger functions the revocation's updates fire (0005, 0006, 0007) read
no other table on UPDATE, so nothing else is needed.

Downgrade revokes exactly what upgrade granted.

Revision ID: 0009_policy_admin_revocation
Revises: 0008_audit_append_only
Create Date: 2026-12-08
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0009_policy_admin_revocation"
down_revision: str | None = "0008_audit_append_only"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Literal statements (role agentguard_policy_admin); nothing is interpolated.
_GRANTS = (
    "GRANT SELECT ON TABLE tenants TO agentguard_policy_admin",
    "GRANT SELECT ON TABLE execution_grants TO agentguard_policy_admin",
    "GRANT UPDATE (status) ON TABLE execution_grants TO agentguard_policy_admin",
)
# Exactly the inverse, in reverse order.
_REVOKES = (
    "REVOKE UPDATE (status) ON TABLE execution_grants FROM agentguard_policy_admin",
    "REVOKE SELECT ON TABLE execution_grants FROM agentguard_policy_admin",
    "REVOKE SELECT ON TABLE tenants FROM agentguard_policy_admin",
)


def upgrade() -> None:
    for statement in _GRANTS:
        op.execute(statement)


def downgrade() -> None:
    for statement in _REVOKES:
        op.execute(statement)
