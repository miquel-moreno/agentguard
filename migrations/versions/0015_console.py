"""Reviewer accounts of the console: schema, tables, triggers, roles (TASK-041, ADR-004 §4).

Schema `console`, owned by the migration owner, with four tables:

- `accounts`: one login per existing reviewer (`UNIQUE (tenant_id, reviewer_id)` and the
  composite FK to `reviewer_principals`), the login name unique across tenants, the
  Argon2id hash, and `credential_generation` (Amendment 1, DR-02);
- `sessions`: the SHA-256 of an opaque token, its `kind` and the generation it was issued
  for. The schema only: no session exists before TASK-042;
- `sign_in_throttle`: failure counters by a hash, never by a name. The schema only too;
- `security_events`: the append-only sign-in history. It holds ids and fixed codes; the
  login name that was typed is never stored.

Triggers, for every role and the owner, with the SQLSTATE style of 0008 and 0011 (23514
with a pseudo-constraint name; no value in the message):

- `trg_console_accounts_guard`: `id`, `tenant_id`, `reviewer_id` and `login_name` never
  change (`console_accounts_immutable`), and `credential_generation` never goes down
  (`console_accounts_generation`);
- `trg_console_security_events_append_only` and `..._no_truncate`: no UPDATE, DELETE or
  TRUNCATE (`console_security_events_append_only`).

Roles (NOLOGIN, created idempotently like 0003 and 0013; cluster-wide):

- `agentguard_console`: the running console, through the login `console_app`
  (`agentguard.cli.db bootstrap-logins`). Nothing in `public`;
- `agentguard_console_admin`: `python -m agentguard.cli.accounts create | disable | reset`;
- `agentguard_console_purge`: `… accounts purge` (Amendment 3, DR-07): SELECT and DELETE on
  `sessions` and `sign_in_throttle`, nothing else.

`agentguard_gateway` gets its column-level SELECTs here, so that TASK-042 needs no grant
change. The password hash is readable by `agentguard_console` only (and the owner). The
`DELETE` of the admin role on `sessions` is wider than ADR §4's "of expired rows": a grant
cannot name rows. No admin command uses it.

Foreign keys are checked with the table owner's privileges, so no role needs a grant for
them.

Downgrade: revokes the grants in `public`, drops the tables (with every account, session
and security event in them), the functions, the sequence and the schema, then each role
unless another database still holds privileges for it (as 0013). `console_app` keeps its
login; run `bootstrap-logins` again after a new upgrade. The `console_account.*` rows of
`audit_events` stay: that table is append-only.

Revision ID: 0015_console (at most 32 characters)
Revises: 0014_reservation_seq
Create Date: 2026-12-13
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0015_console"
down_revision: str | None = "0014_reservation_seq"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CONSOLE = "agentguard_console"
CONSOLE_ADMIN = "agentguard_console_admin"
CONSOLE_PURGE = "agentguard_console_purge"
ROLES = (CONSOLE, CONSOLE_ADMIN, CONSOLE_PURGE)

# agentguard.domain.accounts.LOGIN_NAME_PATTERN, kept literal: migrations never import
# application code (tests/unit/test_console_migration.py keeps both equal).
LOGIN_NAME_PATTERN = "[a-z0-9][a-z0-9._-]{2,63}"

TABLES: tuple[str, ...] = (
    f"""
CREATE TABLE console.accounts (
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    reviewer_id uuid NOT NULL,
    login_name text NOT NULL,
    password_hash text NOT NULL,
    status text NOT NULL DEFAULT 'active',
    must_change_password boolean NOT NULL DEFAULT true,
    initial_password_expires_at timestamptz,
    credential_generation bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    password_changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT pk_console_accounts PRIMARY KEY (id),
    CONSTRAINT uq_console_accounts_reviewer UNIQUE (tenant_id, reviewer_id),
    CONSTRAINT uq_console_accounts_login_name UNIQUE (login_name),
    CONSTRAINT fk_console_accounts_reviewer FOREIGN KEY (tenant_id, reviewer_id)
        REFERENCES public.reviewer_principals (tenant_id, id),
    CONSTRAINT ck_console_accounts_login_name CHECK (login_name ~ '^{LOGIN_NAME_PATTERN}$'),
    CONSTRAINT ck_console_accounts_status CHECK (status IN ('active', 'disabled')),
    CONSTRAINT ck_console_accounts_generation CHECK (credential_generation >= 1)
)
""",
    """
CREATE TABLE console.sessions (
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL,
    token_hash char(64) NOT NULL,
    kind text NOT NULL,
    credential_generation bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoke_reason text,
    CONSTRAINT pk_console_sessions PRIMARY KEY (id),
    CONSTRAINT uq_console_sessions_token_hash UNIQUE (token_hash),
    CONSTRAINT fk_console_sessions_account FOREIGN KEY (account_id)
        REFERENCES console.accounts (id),
    CONSTRAINT ck_console_sessions_token_hash CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_console_sessions_kind CHECK (kind IN ('full', 'password_change')),
    CONSTRAINT ck_console_sessions_generation CHECK (credential_generation >= 1),
    CONSTRAINT ck_console_sessions_absolute CHECK (absolute_expires_at > created_at),
    CONSTRAINT ck_console_sessions_idle CHECK (idle_expires_at <= absolute_expires_at),
    CONSTRAINT ck_console_sessions_revoke_reason CHECK (
        revoke_reason IS NULL OR revoke_reason IN
        ('SIGN_OUT', 'ROTATED', 'PASSWORD_CHANGED', 'ACCOUNT_DISABLED', 'ACCOUNT_RESET')
    )
)
""",
    """
CREATE TABLE console.sign_in_throttle (
    kind text NOT NULL,
    key_hash char(64) NOT NULL,
    consecutive_failures integer NOT NULL DEFAULT 0,
    blocked_until timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT pk_console_sign_in_throttle PRIMARY KEY (kind, key_hash),
    CONSTRAINT ck_console_sign_in_throttle_kind CHECK (kind IN ('account', 'source')),
    CONSTRAINT ck_console_sign_in_throttle_key_hash CHECK (key_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_console_sign_in_throttle_failures CHECK (consecutive_failures >= 0)
)
""",
    """
CREATE TABLE console.security_events (
    id bigserial NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    event_type text NOT NULL,
    account_id uuid,
    tenant_id uuid,
    reason_code text NOT NULL,
    correlation_id uuid NOT NULL,
    CONSTRAINT pk_console_security_events PRIMARY KEY (id)
)
""",
)

# `token_hash` is indexed by its UNIQUE constraint.
INDEXES: tuple[str, ...] = (
    "CREATE INDEX ix_console_sessions_account ON console.sessions (account_id)",
    "CREATE INDEX ix_console_sign_in_throttle_updated ON console.sign_in_throttle (updated_at)",
)

FUNCTIONS: tuple[str, ...] = (
    """
CREATE FUNCTION console.accounts_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF ROW(NEW.id, NEW.tenant_id, NEW.reviewer_id, NEW.login_name)
        IS DISTINCT FROM ROW(OLD.id, OLD.tenant_id, OLD.reviewer_id, OLD.login_name) THEN
        RAISE EXCEPTION 'console.accounts: an account is never bound to another person'
            USING ERRCODE = 'check_violation',
                  CONSTRAINT = 'console_accounts_immutable';
    END IF;
    IF NEW.credential_generation < OLD.credential_generation THEN
        RAISE EXCEPTION 'console.accounts: the credential generation only increases'
            USING ERRCODE = 'check_violation',
                  CONSTRAINT = 'console_accounts_generation';
    END IF;
    RETURN NEW;
END
$$
""",
    """
CREATE FUNCTION console.security_events_append_only() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'console.security_events is append-only'
        USING DETAIL = TG_OP || ' is not allowed on console.security_events',
              ERRCODE = 'check_violation',
              CONSTRAINT = 'console_security_events_append_only';
    RETURN NULL;
END
$$
""",
)

TRIGGERS: tuple[str, ...] = (
    "CREATE TRIGGER trg_console_accounts_guard BEFORE UPDATE ON console.accounts "
    "FOR EACH ROW EXECUTE FUNCTION console.accounts_guard()",
    "CREATE TRIGGER trg_console_security_events_append_only BEFORE UPDATE OR DELETE "
    "ON console.security_events "
    "FOR EACH ROW EXECUTE FUNCTION console.security_events_append_only()",
    "CREATE TRIGGER trg_console_security_events_no_truncate BEFORE TRUNCATE "
    "ON console.security_events "
    "FOR EACH STATEMENT EXECUTE FUNCTION console.security_events_append_only()",
)

# Literal statements: the complete list of ADR-004 §4 and, for the purge role, Amendment 3.
CONSOLE_GRANTS: tuple[str, ...] = (
    "GRANT USAGE ON SCHEMA console TO agentguard_console",
    "GRANT SELECT ON TABLE console.accounts TO agentguard_console",
    "GRANT UPDATE (password_hash, must_change_password, initial_password_expires_at, "
    "password_changed_at, credential_generation) ON TABLE console.accounts TO agentguard_console",
    "GRANT SELECT, INSERT ON TABLE console.sessions TO agentguard_console",
    "GRANT UPDATE (idle_expires_at, revoked_at, revoke_reason) ON TABLE console.sessions "
    "TO agentguard_console",
    "GRANT SELECT, INSERT, UPDATE ON TABLE console.sign_in_throttle TO agentguard_console",
    "GRANT INSERT ON TABLE console.security_events TO agentguard_console",
    "GRANT USAGE ON SEQUENCE console.security_events_id_seq TO agentguard_console",
)
GATEWAY_GRANTS: tuple[str, ...] = (
    "GRANT USAGE ON SCHEMA console TO agentguard_gateway",
    "GRANT SELECT (id, tenant_id, reviewer_id, status, must_change_password, "
    "credential_generation) ON TABLE console.accounts TO agentguard_gateway",
    "GRANT SELECT (id, account_id, token_hash, kind, credential_generation, idle_expires_at, "
    "absolute_expires_at, revoked_at) ON TABLE console.sessions TO agentguard_gateway",
)
ADMIN_CONSOLE_GRANTS: tuple[str, ...] = (
    "GRANT USAGE ON SCHEMA console TO agentguard_console_admin",
    "GRANT INSERT ON TABLE console.accounts TO agentguard_console_admin",
    # Every column but password_hash.
    "GRANT SELECT (id, tenant_id, reviewer_id, login_name, status, must_change_password, "
    "initial_password_expires_at, credential_generation, created_at, password_changed_at) "
    "ON TABLE console.accounts TO agentguard_console_admin",
    "GRANT UPDATE (status, password_hash, must_change_password, initial_password_expires_at, "
    "password_changed_at, credential_generation) ON TABLE console.accounts "
    "TO agentguard_console_admin",
    "GRANT SELECT (id, account_id, revoked_at) ON TABLE console.sessions "
    "TO agentguard_console_admin",
    "GRANT UPDATE (revoked_at, revoke_reason) ON TABLE console.sessions "
    "TO agentguard_console_admin",
    "GRANT DELETE ON TABLE console.sessions TO agentguard_console_admin",
    "GRANT SELECT, UPDATE, DELETE ON TABLE console.sign_in_throttle TO agentguard_console_admin",
)
ADMIN_PUBLIC_GRANTS: tuple[str, ...] = (
    "GRANT USAGE ON SCHEMA public TO agentguard_console_admin",
    "GRANT SELECT ON TABLE public.tenants, public.reviewer_principals TO agentguard_console_admin",
    "GRANT INSERT ON TABLE public.audit_events TO agentguard_console_admin",
    "GRANT USAGE ON SEQUENCE public.audit_events_id_seq TO agentguard_console_admin",
)
PURGE_GRANTS: tuple[str, ...] = (
    "GRANT USAGE ON SCHEMA console TO agentguard_console_purge",
    "GRANT SELECT, DELETE ON TABLE console.sessions, console.sign_in_throttle "
    "TO agentguard_console_purge",
)
GRANTS: tuple[str, ...] = (
    *CONSOLE_GRANTS,
    *GATEWAY_GRANTS,
    *ADMIN_CONSOLE_GRANTS,
    *ADMIN_PUBLIC_GRANTS,
    *PURGE_GRANTS,
)
# The grants in schema `console` go with its objects; those in `public` are revoked.
REVOKES: tuple[str, ...] = tuple(
    statement.replace("GRANT ", "REVOKE ", 1).replace(" TO agentguard_", " FROM agentguard_")
    for statement in reversed(ADMIN_PUBLIC_GRANTS)
)

UPGRADE: tuple[str, ...] = (
    "CREATE SCHEMA console",
    *TABLES,
    *INDEXES,
    *FUNCTIONS,
    *TRIGGERS,
    "REVOKE ALL ON SCHEMA console FROM PUBLIC",
    "REVOKE ALL ON ALL TABLES IN SCHEMA console FROM PUBLIC",
    "REVOKE ALL ON ALL SEQUENCES IN SCHEMA console FROM PUBLIC",
    *GRANTS,
)
# No CASCADE: anything unexpected in the schema stops the downgrade.
DOWNGRADE: tuple[str, ...] = (
    *REVOKES,
    "DROP TABLE console.security_events",
    "DROP TABLE console.sign_in_throttle",
    "DROP TABLE console.sessions",
    "DROP TABLE console.accounts",
    "DROP FUNCTION console.security_events_append_only()",
    "DROP FUNCTION console.accounts_guard()",
    "DROP SCHEMA console",
)

_CREATE_ROLE_IF_ABSENT = """
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{role}') THEN
        CREATE ROLE {role} NOLOGIN;
    END IF;
EXCEPTION
    -- Another session created it between the check and CREATE ROLE.
    WHEN duplicate_object THEN NULL;
END
$$
"""

_DROP_ROLE_IF_UNUSED = """
DO $$
BEGIN
    DROP ROLE IF EXISTS {role};
EXCEPTION
    -- Another database still holds privileges for it: keep it for that database.
    WHEN dependent_objects_still_exist THEN
        RAISE NOTICE 'role % kept: another database still uses it', '{role}';
END
$$
"""


def _known(role: str) -> str:
    # Only the fixed role names above are ever interpolated.
    if role not in ROLES:
        raise ValueError("not a role of this migration")
    return role


def create_role_sql(role: str) -> str:
    return _CREATE_ROLE_IF_ABSENT.format(role=_known(role))


def drop_role_sql(role: str) -> str:
    return _DROP_ROLE_IF_UNUSED.format(role=_known(role))


def upgrade() -> None:
    for role in ROLES:
        op.execute(create_role_sql(role))
    for statement in UPGRADE:
        op.execute(statement)


def downgrade() -> None:
    for statement in DOWNGRADE:
        op.execute(statement)
    for role in reversed(ROLES):
        op.execute(drop_role_sql(role))
