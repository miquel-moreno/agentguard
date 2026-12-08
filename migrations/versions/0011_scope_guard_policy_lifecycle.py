"""Policy version lifecycle trigger and the executor's scope read (TASK-015).

External audit 2026-12-08, gate C3 (findings M06 and H03).

1. `trg_policy_versions_immutable` (BEFORE UPDATE OR DELETE, FOR EACH ROW) runs
   `policy_versions_immutable()`. Like the 0008 audit trigger it binds every role, the
   table owner (the migration owner) included. A violation raises SQLSTATE 23514
   (check_violation) with the pseudo-constraint name `policy_versions_immutable`.

   Status transitions (`STATUS_TRANSITIONS`; the lifecycle is draft -> published ->
   revoked, and only `persistence.revocation` changes a status in the code paths):

   | from      | allowed to           | content and identity                     |
   |-----------|----------------------|------------------------------------------|
   | draft     | draft, published     | editable (not yet published)             |
   | published | published, revoked   | frozen; `revoked_at` set only -> revoked |
   | revoked   | revoked              | frozen, `revoked_at` included            |

   "Frozen" means every column except `status` and `revoked_at` (`id`, `tenant_id`,
   `version`, `document`, `sha256`, `published_at`, and any column added later) keeps
   its value; `revoked_at` may change only on published -> revoked. Hence revoked ->
   published, revoked -> draft, published -> draft and draft -> revoked are rejected,
   as is DELETE of a published or revoked version (a draft may be deleted). INSERT is
   not restricted: the seed (and the test helpers) publish by inserting a version as
   `published`, and the 0002 constraints (one published version per tenant, the
   `published_at` / `revoked_at` checks) still apply. An UPDATE that changes nothing is
   allowed in every status.

   Privileges are checked before triggers: `agentguard_policy_admin` (UPDATE on
   `status`, `revoked_at` only) still gets 42501 for the content columns; the gateway
   and the executor have no UPDATE at all. Limits as in 0008: a superuser or the owner
   can still disable or drop the trigger; that is deliberate, visible DDL.

2. `GRANT SELECT ON TABLE agent_subject_scopes TO agentguard_executor`: T4 re-checks
   the requesting agent's scope after its locks with the query the T1 facts use
   (`persistence.orders.get_agent_order`), which reads that table. Table-level SELECT,
   as for every other table the executor reads (0003, 0006, 0007). Nothing else.

Downgrade drops the trigger and its function and revokes exactly that SELECT; no rows
are touched.

Revision ID: 0011_policy_lifecycle (at most 32 characters: alembic_version.version_num
is varchar(32); the file name is longer and that is fine)
Revises: 0010_read_only_tools
Create Date: 2026-12-08
"""

from collections.abc import Mapping, Sequence

from alembic import op

revision: str = "0011_policy_lifecycle"
down_revision: str | None = "0010_read_only_tools"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "policy_versions"
FUNCTION = "policy_versions_immutable"
CONSTRAINT = "policy_versions_immutable"
TRIGGER = "trg_policy_versions_immutable"

# Every status a version may move to from each status (identity included).
STATUS_TRANSITIONS: Mapping[str, tuple[str, ...]] = {
    "draft": ("draft", "published"),
    "published": ("published", "revoked"),
    "revoked": ("revoked",),
}
# Statuses whose content and identity are frozen (and which are never deleted).
FROZEN_STATUSES: tuple[str, ...] = ("published", "revoked")
# The only transition that may set `revoked_at`.
REVOCATION: tuple[str, str] = ("published", "revoked")

# Literal statements (role agentguard_executor); nothing is interpolated.
GRANT_SCOPE_READ = "GRANT SELECT ON TABLE agent_subject_scopes TO agentguard_executor"
REVOKE_SCOPE_READ = "REVOKE SELECT ON TABLE agent_subject_scopes FROM agentguard_executor"


def _sql_list(values: Sequence[str]) -> str:
    # Only the fixed identifiers above are ever interpolated.
    return ", ".join(f"'{value}'" for value in values)


def _function_sql() -> str:
    allowed = "\n".join(
        f"        WHEN '{source}' THEN NEW.status IN ({_sql_list(targets)})"
        for source, targets in STATUS_TRANSITIONS.items()
    )
    frozen = _sql_list(FROZEN_STATUSES)
    revoked_from, revoked_to = REVOCATION
    return f"""
CREATE FUNCTION {FUNCTION}() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.status IN ({frozen}) THEN
            RAISE EXCEPTION 'policy_versions: a published or revoked version is never deleted'
                USING DETAIL = 'status ' || OLD.status,
                      ERRCODE = 'check_violation',
                      CONSTRAINT = '{CONSTRAINT}';
        END IF;
        RETURN OLD;
    END IF;

    IF NOT COALESCE(CASE OLD.status
{allowed}
        ELSE false
    END, false) THEN
        RAISE EXCEPTION 'policy_versions: illegal status transition'
            USING DETAIL = OLD.status || ' -> ' || NEW.status,
                  ERRCODE = 'check_violation',
                  CONSTRAINT = '{CONSTRAINT}';
    END IF;

    IF OLD.status IN ({frozen}) THEN
        IF (to_jsonb(NEW) - 'status' - 'revoked_at')
            IS DISTINCT FROM (to_jsonb(OLD) - 'status' - 'revoked_at') THEN
            RAISE EXCEPTION 'policy_versions: a published version''s content is immutable'
                USING DETAIL = 'status ' || OLD.status,
                      ERRCODE = 'check_violation',
                      CONSTRAINT = '{CONSTRAINT}';
        END IF;
        IF NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
           AND NOT (OLD.status = '{revoked_from}' AND NEW.status = '{revoked_to}') THEN
            RAISE EXCEPTION 'policy_versions: revoked_at is set only by the revocation'
                USING DETAIL = OLD.status || ' -> ' || NEW.status,
                      ERRCODE = 'check_violation',
                      CONSTRAINT = '{CONSTRAINT}';
        END IF;
    END IF;

    RETURN NEW;
END
$$
"""


def upgrade() -> None:
    op.execute(_function_sql())
    op.execute(
        f"CREATE TRIGGER {TRIGGER} BEFORE UPDATE OR DELETE ON {TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {FUNCTION}()"
    )
    op.execute(GRANT_SCOPE_READ)


def downgrade() -> None:
    op.execute(REVOKE_SCOPE_READ)
    op.execute(f"DROP TRIGGER {TRIGGER} ON {TABLE}")
    op.execute(f"DROP FUNCTION {FUNCTION}()")
