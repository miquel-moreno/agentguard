"""Reviewer accounts, operator side (TASK-041, ADR-004 §6; DR-02, DR-07, DR-12).

One transaction per command. `create_account`, `disable_account` and `reset_account` start
with `SET LOCAL ROLE agentguard_console_admin`, `purge` with the separate
`SET LOCAL ROLE agentguard_console_purge`; both then set `lock_timeout = '5s'`.

Credential lifecycle (Amendment 1, DR-02). `disable` and `reset` lock the account row and, in
the same transaction, raise `credential_generation` and revoke every session that is not
revoked yet. Lock order, here and in the console: account, then its sessions. A re-enabled
account never revives an old session, because the generation never goes down.

Callers pass a password **hash**: the plaintext never reaches this module, and the hashing
is done before the transaction, outside any lock.

Audit. Each change writes exactly one `audit_events` row: actor type `operator-cli`, actor
id the operator's name, the account's tenant, no correlation id and the payload
`{account_id, reviewer_id}`. It is not a request event: it has no `request_id`, so no
request's trace, verifier or oracle query reads it. `disable` on a disabled account changes
nothing and writes nothing. The purge is housekeeping, and its role cannot write an event.

`purge` takes no account lock. If it meets a `reset` or `disable` on the same old sessions,
one of the two may fail with a lock error, with nothing changed: run it again.
"""

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

from sqlalchemy import Connection, Engine, text

from agentguard.domain.accounts import (
    HARD_STOP_FAILURES,
    SESSION_RETENTION_DAYS,
    TEMPORARY_PASSWORD_LIFETIME_HOURS,
    THROTTLE_RETENTION_HOURS,
    AccountStatus,
    SessionRevokeReason,
    ThrottleKind,
    account_throttle_key,
    valid_login_name,
)
from agentguard.domain.canonical import JsonValue, canonical_text
from agentguard.domain.revocation import valid_operator
from agentguard.persistence.roles import CONSOLE_ADMIN_ROLE, CONSOLE_PURGE_ROLE, enter_role

ACTOR_TYPE = "operator-cli"
EVENT_CREATED = "console_account.created"
EVENT_DISABLED = "console_account.disabled"
EVENT_RESET = "console_account.reset"


class CreateResult(StrEnum):
    CREATED = "created"
    UNKNOWN_REVIEWER = "unknown_reviewer"  # no such tenant, or no such active reviewer in it
    REVIEWER_HAS_ACCOUNT = "reviewer_has_account"
    LOGIN_TAKEN = "login_taken"  # in any tenant


class DisableResult(StrEnum):
    DISABLED = "disabled"
    ALREADY_DISABLED = "already_disabled"
    UNKNOWN_ACCOUNT = "unknown_account"


class ResetResult(StrEnum):
    RESET = "reset"
    UNKNOWN_ACCOUNT = "unknown_account"


@dataclass(frozen=True, slots=True)
class PurgeCounts:
    sessions: int
    throttle: int


# --- statements ---------------------------------------------------------------------------

_SET_LOCK_TIMEOUT: Final = text("SET LOCAL lock_timeout = '5s'")
_REVIEWER: Final = text(
    "SELECT t.id AS tenant_id, r.id AS reviewer_id FROM tenants t "
    "JOIN reviewer_principals r ON r.tenant_id = t.id "
    "WHERE t.slug = :tenant_slug AND r.name = :reviewer_name AND r.status = 'active'"
)
# ON CONFLICT waits for a concurrent insert of the same reviewer or login, then does nothing.
_INSERT_ACCOUNT: Final = text(
    "INSERT INTO console.accounts (tenant_id, reviewer_id, login_name, password_hash, status, "
    "must_change_password, initial_password_expires_at) "
    "VALUES (:tenant_id, :reviewer_id, :login_name, :password_hash, 'active', true, "
    "clock_timestamp() + make_interval(hours => :lifetime_hours)) "
    "ON CONFLICT DO NOTHING RETURNING id"
)
_REVIEWER_HAS_ACCOUNT: Final = text(
    "SELECT 1 FROM console.accounts WHERE tenant_id = :tenant_id AND reviewer_id = :reviewer_id"
)
_TENANT: Final = text("SELECT id FROM tenants WHERE slug = :tenant_slug")
_LOCK_ACCOUNT: Final = text(
    "SELECT id, reviewer_id, status FROM console.accounts "
    "WHERE tenant_id = :tenant_id AND login_name = :login_name FOR UPDATE"
)
_DISABLE_ACCOUNT: Final = text(
    "UPDATE console.accounts SET status = 'disabled', "
    "credential_generation = credential_generation + 1 WHERE id = :account_id"
)
_RESET_ACCOUNT: Final = text(
    "UPDATE console.accounts SET password_hash = :password_hash, must_change_password = true, "
    "initial_password_expires_at = clock_timestamp() + make_interval(hours => :lifetime_hours), "
    "password_changed_at = clock_timestamp(), status = 'active', "
    "credential_generation = credential_generation + 1 WHERE id = :account_id"
)
_REVOKE_SESSIONS: Final = text(
    "UPDATE console.sessions SET revoked_at = clock_timestamp(), revoke_reason = :reason "
    "WHERE account_id = :account_id AND revoked_at IS NULL"
)
_CLEAR_THROTTLE: Final = text(
    "DELETE FROM console.sign_in_throttle WHERE kind = :kind AND key_hash = :key_hash"
)
_INSERT_AUDIT: Final = text(
    "INSERT INTO audit_events (tenant_id, actor_type, actor_id, event_type, payload) "
    "VALUES (:tenant_id, :actor_type, :actor_id, :event_type, CAST(:payload AS jsonb))"
)

# The purge (DR-07). `now()`: one instant, the transaction's start, by the database clock.
# `idle_expires_at <= absolute_expires_at` (CHECK), so the idle expiry is the first one.
# A block that is over is no block. A hard-stopped row stays whatever its age.
_COUNT_SESSIONS: Final = text(
    "SELECT count(*) FROM console.sessions "
    "WHERE revoked_at < now() - make_interval(days => :days) "
    "OR idle_expires_at < now() - make_interval(days => :days)"
)
_DELETE_SESSIONS: Final = text(
    "DELETE FROM console.sessions "
    "WHERE revoked_at < now() - make_interval(days => :days) "
    "OR idle_expires_at < now() - make_interval(days => :days)"
)
_COUNT_THROTTLE: Final = text(
    "SELECT count(*) FROM console.sign_in_throttle "
    "WHERE (blocked_until IS NULL OR blocked_until <= now()) "
    "AND updated_at < now() - make_interval(hours => :hours) "
    "AND consecutive_failures < :hard_stop"
)
_DELETE_THROTTLE: Final = text(
    "DELETE FROM console.sign_in_throttle "
    "WHERE (blocked_until IS NULL OR blocked_until <= now()) "
    "AND updated_at < now() - make_interval(hours => :hours) "
    "AND consecutive_failures < :hard_stop"
)


# --- helpers ------------------------------------------------------------------------------


@contextmanager
def _transaction(engine: Engine, role: str) -> Iterator[Connection]:
    with engine.begin() as connection:
        enter_role(connection, role)  # first statement
        connection.execute(_SET_LOCK_TIMEOUT)
        yield connection


def _check(login_name: str, operator: str) -> None:
    # The CLI validates first; defence in depth. Fixed texts: never the value.
    if not valid_login_name(login_name):
        raise ValueError("invalid login name")
    if not valid_operator(operator):
        raise ValueError("invalid operator name")


def account_payload(account_id: uuid.UUID, reviewer_id: uuid.UUID) -> dict[str, JsonValue]:
    """Ids only: never the login name or anything else that was typed."""
    return {"account_id": str(account_id), "reviewer_id": str(reviewer_id)}


def _audit(
    connection: Connection,
    *,
    tenant_id: uuid.UUID,
    operator: str,
    event_type: str,
    account_id: uuid.UUID,
    reviewer_id: uuid.UUID,
) -> None:
    connection.execute(
        _INSERT_AUDIT,
        {
            "tenant_id": tenant_id,
            "actor_type": ACTOR_TYPE,
            "actor_id": operator,
            "event_type": event_type,
            "payload": canonical_text(account_payload(account_id, reviewer_id)),
        },
    )


def _locked_account(
    connection: Connection, tenant_slug: str, login_name: str
) -> tuple[uuid.UUID, Any] | None:
    """(tenant id, the locked account row), or None. Another tenant's login is unknown."""
    tenant_id = connection.execute(_TENANT, {"tenant_slug": tenant_slug}).scalar_one_or_none()
    if tenant_id is None:
        return None
    row = connection.execute(
        _LOCK_ACCOUNT, {"tenant_id": tenant_id, "login_name": login_name}
    ).one_or_none()
    return None if row is None else (tenant_id, row)


def _revoke_sessions(
    connection: Connection, account_id: uuid.UUID, reason: SessionRevokeReason
) -> None:
    connection.execute(_REVOKE_SESSIONS, {"account_id": account_id, "reason": reason.value})


# --- commands -----------------------------------------------------------------------------


def create_account(
    engine: Engine,
    *,
    tenant_slug: str,
    reviewer_name: str,
    login_name: str,
    password_hash: str,
    operator: str,
) -> CreateResult:
    """Bind a new login to an existing, active reviewer that has none."""
    _check(login_name, operator)
    with _transaction(engine, CONSOLE_ADMIN_ROLE) as connection:
        reviewer = connection.execute(
            _REVIEWER, {"tenant_slug": tenant_slug, "reviewer_name": reviewer_name}
        ).one_or_none()
        if reviewer is None:
            return CreateResult.UNKNOWN_REVIEWER
        ids = {"tenant_id": reviewer.tenant_id, "reviewer_id": reviewer.reviewer_id}
        account_id = connection.execute(
            _INSERT_ACCOUNT,
            {
                **ids,
                "login_name": login_name,
                "password_hash": password_hash,
                "lifetime_hours": TEMPORARY_PASSWORD_LIFETIME_HOURS,
            },
        ).scalar_one_or_none()
        if account_id is None:
            taken = connection.execute(_REVIEWER_HAS_ACCOUNT, ids).first()
            return CreateResult.LOGIN_TAKEN if taken is None else CreateResult.REVIEWER_HAS_ACCOUNT
        _audit(
            connection, **ids, operator=operator, event_type=EVENT_CREATED, account_id=account_id
        )
    return CreateResult.CREATED


def disable_account(
    engine: Engine, *, tenant_slug: str, login_name: str, operator: str
) -> DisableResult:
    """Stop sign-in and end every session. The reviewer's API key is not touched."""
    _check(login_name, operator)
    with _transaction(engine, CONSOLE_ADMIN_ROLE) as connection:
        found = _locked_account(connection, tenant_slug, login_name)
        if found is None:
            return DisableResult.UNKNOWN_ACCOUNT
        tenant_id, account = found
        if account.status == AccountStatus.DISABLED:
            return DisableResult.ALREADY_DISABLED
        connection.execute(_DISABLE_ACCOUNT, {"account_id": account.id})
        _revoke_sessions(connection, account.id, SessionRevokeReason.ACCOUNT_DISABLED)
        _audit(
            connection,
            tenant_id=tenant_id,
            operator=operator,
            event_type=EVENT_DISABLED,
            account_id=account.id,
            reviewer_id=account.reviewer_id,
        )
    return DisableResult.DISABLED


def reset_account(
    engine: Engine, *, tenant_slug: str, login_name: str, password_hash: str, operator: str
) -> ResetResult:
    """A new temporary password on an active account: the only way to re-enable one, and
    the only thing that lifts its hard stop."""
    _check(login_name, operator)
    with _transaction(engine, CONSOLE_ADMIN_ROLE) as connection:
        found = _locked_account(connection, tenant_slug, login_name)
        if found is None:
            return ResetResult.UNKNOWN_ACCOUNT
        tenant_id, account = found
        connection.execute(
            _RESET_ACCOUNT,
            {
                "account_id": account.id,
                "password_hash": password_hash,
                "lifetime_hours": TEMPORARY_PASSWORD_LIFETIME_HOURS,
            },
        )
        _revoke_sessions(connection, account.id, SessionRevokeReason.ACCOUNT_RESET)
        connection.execute(
            _CLEAR_THROTTLE,
            {"kind": ThrottleKind.ACCOUNT.value, "key_hash": account_throttle_key(login_name)},
        )
        _audit(
            connection,
            tenant_id=tenant_id,
            operator=operator,
            event_type=EVENT_RESET,
            account_id=account.id,
            reviewer_id=account.reviewer_id,
        )
    return ResetResult.RESET


def purge(engine: Engine, *, dry_run: bool) -> PurgeCounts:
    """Delete (or, in a dry run, only count) what the retention no longer keeps."""
    sessions = {"days": SESSION_RETENTION_DAYS}
    throttle = {"hours": THROTTLE_RETENTION_HOURS, "hard_stop": HARD_STOP_FAILURES}
    with _transaction(engine, CONSOLE_PURGE_ROLE) as connection:
        if dry_run:
            return PurgeCounts(
                sessions=int(connection.execute(_COUNT_SESSIONS, sessions).scalar_one()),
                throttle=int(connection.execute(_COUNT_THROTTLE, throttle).scalar_one()),
            )
        return PurgeCounts(
            sessions=connection.execute(_DELETE_SESSIONS, sessions).rowcount,
            throttle=connection.execute(_DELETE_THROTTLE, throttle).rowcount,
        )
