"""The console's data layer: the only module of the console that touches the database.

It connects as `console_app`, whose role `agentguard_console` has no privilege on any table
in `public` (migration 0015, ADR-004 §4). It answers `/readyz` (TASK-041) and holds every
statement of the sign-in, the sessions and the password change (TASK-042, ADR-004 §6).

Rules that every method keeps:

- **time** is the database's. A deadline is read in its own statement after the locks, and
  with `clock_timestamp()`, so that waiting for a lock cannot stretch it;
- **locks** are taken in one order: account row, throttle row, session rows. A password
  change locks its own session before the throttle row, which is safe: whoever holds a
  throttle row without the account's lock waits for no session. A failed sign-in locks no
  account: source row, then account throttle row; a wrong current password, only the
  account's throttle row. No lock is held while a
  password is hashed or the gateway is called. `console_app` waits 5 s for a lock at most
  (`agentguard.cli.db`);
- **counters** are moved by one `INSERT … ON CONFLICT DO UPDATE … WHERE not blocked …
  RETURNING`. No row back means that the counter was blocked already: a parallel request
  crossed the limit first, and this one counts as blocked, not as a failure;
- a database error is one fixed log line and `StoreUnavailableError`: the 503 page.

`_pause` does nothing. The race tests replace it in a subclass that lives in `tests/`, so
the image contains no hook (ADR-004 Amendment 4).

The import guard (tests/unit/console/test_console_packaging.py) lets this module, and no
other one of the console, import two names of `agentguard.db` and four of SQLAlchemy. It
never imports `agentguard.persistence`.
"""

import asyncio
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Final, Protocol

from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import SQLAlchemyError

from agentguard.config import Settings
from agentguard.console.readiness import READINESS_TIMEOUT_SECONDS
from agentguard.correlation import get_logger
from agentguard.db import EngineProbe, build_console_engine
from agentguard.domain.accounts import (
    ACCOUNT_FAILURE_LIMIT,
    FIRST_WAIT_SECONDS,
    HARD_STOP_FAILURES,
    LONGEST_WAIT_SECONDS,
    SOURCE_FAILURE_LIMIT,
    SOURCE_WINDOW_SECONDS,
    UNVERIFIED_FAILURES_CAP,
    AccountStatus,
    SecurityEvent,
    SessionKind,
    SessionRevokeReason,
    SignInReason,
)
from agentguard.domain.sessions import (
    SESSION_EXTENSION_INTERVAL_SECONDS,
    ReviewerStanding,
    SessionSnapshot,
)

logger = get_logger(__name__)


class StoreUnavailableError(Exception):
    """The database did not answer, or a lock was not free in time. Fixed text."""

    def __init__(self) -> None:
        super().__init__("the console's database is not available")


# --- what the methods take and give -------------------------------------------------------


@dataclass(frozen=True, slots=True)
class StoredSession:
    session_id: uuid.UUID
    account_id: uuid.UUID
    login_name: str = field(repr=False)
    snapshot: SessionSnapshot


@dataclass(frozen=True, slots=True)
class ThrottleKeys:
    """Hashes only. `account` for a name that has an account, `unknown_login` for one that
    has none: the statement picks, so both cases run the same one."""

    account: str = field(repr=False)
    unknown_login: str = field(repr=False)
    source: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class AccountRow:
    account_id: uuid.UUID
    tenant_id: uuid.UUID
    password_hash: str = field(repr=False)
    generation: int
    active: bool


@dataclass(frozen=True, slots=True)
class Lookup:
    """What is known before any password is checked."""

    account: AccountRow | None
    account_key: str = field(repr=False)  # the throttle row that applies
    hard_stopped: bool
    waiting: SignInReason | None  # ACCOUNT_WAIT, SOURCE_WAIT or None


@dataclass(frozen=True, slots=True)
class Failure:
    """One failed sign-in. `account_key` is None if only the source counts."""

    reason: SignInReason
    source_key: str = field(repr=False)
    account_key: str | None = field(repr=False)
    verified: bool  # an existing account's password was checked, and it was wrong
    account_id: uuid.UUID | None
    tenant_id: uuid.UUID | None


@dataclass(frozen=True, slots=True)
class Lifetime:
    idle_seconds: int
    absolute_seconds: int


@dataclass(frozen=True, slots=True)
class SignIn:
    """A verified password, to be turned into a session if nothing changed since."""

    account: AccountRow  # as it was read before the password was checked
    account_key: str = field(repr=False)
    source_key: str = field(repr=False)
    token_hash: str = field(repr=False)
    presented_hashes: Sequence[str] = field(repr=False)  # of the cookies of the request


@dataclass(frozen=True, slots=True)
class PasswordCheck:
    """What a password change needs to know before the current password is checked. `blocked`
    is ACCOUNT_WAIT or HARD_STOPPED: then that password is not checked at all."""

    password_hash: str = field(repr=False)
    blocked: SignInReason | None


@dataclass(frozen=True, slots=True)
class PasswordChange:
    account_id: uuid.UUID
    account_key: str = field(repr=False)
    session_id: uuid.UUID
    generation: int
    password_hash: str = field(repr=False)
    token_hash: str = field(repr=False)


class ChangeOutcome(Enum):
    CHANGED = "changed"
    SESSION_ENDED = "session ended"  # or the credentials changed, since it was admitted
    BLOCKED = "blocked"  # a limit was crossed since the password was checked


class ConsoleDatabase(Protocol):
    async def reachable(self) -> bool: ...

    async def session(self, token_hash: str) -> StoredSession | None: ...

    async def extend(self, session_id: uuid.UUID, idle_seconds: int) -> datetime | None: ...

    async def sign_out(self, session_id: uuid.UUID, correlation_id: uuid.UUID) -> None: ...

    async def look_up(self, login: str, keys: ThrottleKeys) -> Lookup: ...

    async def record_failure(self, failure: Failure, correlation_id: uuid.UUID) -> bool: ...

    async def record_waiting(
        self, lookup: Lookup, reason: SignInReason, correlation_id: uuid.UUID
    ) -> None: ...

    async def sign_in(
        self, request: SignIn, lifetime: Lifetime, correlation_id: uuid.UUID
    ) -> SessionKind | SignInReason: ...

    async def replace_hash(self, account_id: uuid.UUID, verified: str, new: str) -> None: ...

    async def password_check(
        self, account_id: uuid.UUID, account_key: str
    ) -> PasswordCheck | None: ...

    async def record_wrong_password(
        self, account_id: uuid.UUID, account_key: str, correlation_id: uuid.UUID
    ) -> bool: ...

    async def record_password_blocked(
        self, account_id: uuid.UUID, reason: SignInReason, correlation_id: uuid.UUID
    ) -> None: ...

    async def change_password(
        self, change: PasswordChange, lifetime: Lifetime, correlation_id: uuid.UUID
    ) -> ChangeOutcome: ...


# --- statements ---------------------------------------------------------------------------

_SESSION: Final = text(
    "SELECT s.id AS session_id, s.kind, s.credential_generation AS generation, "
    "s.revoked_at IS NOT NULL AS revoked, s.idle_expires_at, s.absolute_expires_at, "
    "a.id AS account_id, a.login_name, a.status, a.must_change_password, "
    "a.credential_generation AS account_generation, now() AS now "
    "FROM console.sessions s JOIN console.accounts a ON a.id = s.account_id "
    "WHERE s.token_hash = :token_hash"
)
# The conditional statement of ADR-004 §6, "Idle extension". `_LOCK_SESSION` runs before it,
# so any wait is over when the conditions are judged: alone, it would judge them before
# waiting, and again afterwards only if the row had changed.
_EXTEND: Final = text(
    "UPDATE console.sessions AS s SET idle_expires_at = least("
    "clock_timestamp() + make_interval(secs => CAST(:idle AS double precision)), "
    "s.absolute_expires_at) "
    "FROM console.accounts AS a "
    "WHERE s.id = :session_id AND a.id = s.account_id AND a.status = 'active' "
    "AND a.credential_generation = s.credential_generation AND s.revoked_at IS NULL "
    "AND s.idle_expires_at > clock_timestamp() AND s.absolute_expires_at > clock_timestamp() "
    "AND least(clock_timestamp() + make_interval(secs => CAST(:idle AS double precision)), "
    "s.absolute_expires_at) "
    ">= s.idle_expires_at + make_interval(secs => CAST(:interval AS double precision)) "
    "RETURNING s.idle_expires_at"
)
_SIGN_OUT: Final = text(
    "UPDATE console.sessions AS s SET revoked_at = clock_timestamp(), revoke_reason = :reason "
    "FROM console.accounts AS a "
    "WHERE s.id = :session_id AND a.id = s.account_id AND s.revoked_at IS NULL "
    "RETURNING s.account_id, a.tenant_id"
)
# The same statement for a name with and without an account: only the row that comes back
# differs.
_LOOK_UP: Final = text(
    "SELECT a.id AS account_id, a.tenant_id, a.password_hash, a.status, "
    "a.credential_generation AS generation, "
    "coalesce(k.consecutive_failures, 0) AS failures, "
    "coalesce(k.blocked_until > clock_timestamp(), false) AS account_waits, "
    "coalesce(o.blocked_until > clock_timestamp(), false) AS source_waits "
    "FROM (SELECT 1 AS one) AS asked "
    "LEFT JOIN console.accounts a ON a.login_name = :login "
    "LEFT JOIN console.sign_in_throttle k ON k.kind = 'account' "
    "AND k.key_hash = CASE WHEN a.id IS NULL THEN CAST(:unknown_login_key AS character(64)) "
    "ELSE CAST(:account_key AS character(64)) END "
    "LEFT JOIN console.sign_in_throttle o ON o.kind = 'source' AND o.key_hash = :source_key"
)
# `greatest` keeps a hard-stopped counter at 100 when a failure that may only reach 99
# follows; the wait starts again either way, as it does for a name without an account.
_COUNT_ACCOUNT_FAILURE: Final = text(
    "INSERT INTO console.sign_in_throttle AS t "
    "(kind, key_hash, consecutive_failures, updated_at) "
    "VALUES ('account', :key, 1, clock_timestamp()) "
    "ON CONFLICT (kind, key_hash) DO UPDATE SET "
    "consecutive_failures = greatest(t.consecutive_failures, "
    "least(t.consecutive_failures + 1, CAST(:cap AS integer))), "
    "blocked_until = CASE WHEN greatest(t.consecutive_failures, "
    "least(t.consecutive_failures + 1, CAST(:cap AS integer))) >= CAST(:limit AS integer) "
    "THEN clock_timestamp() + make_interval(secs => least("
    "CAST(:first_wait AS double precision) * power(CAST(2 AS double precision), "
    "greatest(t.consecutive_failures, least(t.consecutive_failures + 1, "
    "CAST(:cap AS integer))) - CAST(:limit AS integer)), "
    "CAST(:longest_wait AS double precision))) END, "
    "updated_at = clock_timestamp() "
    "WHERE t.blocked_until IS NULL OR t.blocked_until <= clock_timestamp() "
    "RETURNING t.consecutive_failures"
)
_COUNT_SOURCE_FAILURE: Final = text(
    "INSERT INTO console.sign_in_throttle AS t "
    "(kind, key_hash, consecutive_failures, updated_at) "
    "VALUES ('source', :key, 1, clock_timestamp()) "
    "ON CONFLICT (kind, key_hash) DO UPDATE SET "
    "consecutive_failures = CASE WHEN t.updated_at < clock_timestamp() "
    "- make_interval(secs => CAST(:window AS double precision)) THEN 1 "
    "ELSE least(t.consecutive_failures + 1, CAST(:cap AS integer)) END, "
    "blocked_until = CASE WHEN t.updated_at >= clock_timestamp() "
    "- make_interval(secs => CAST(:window AS double precision)) "
    "AND least(t.consecutive_failures + 1, CAST(:cap AS integer)) >= CAST(:limit AS integer) "
    "THEN clock_timestamp() + make_interval(secs => least("
    "CAST(:first_wait AS double precision) * power(CAST(2 AS double precision), "
    "least(t.consecutive_failures + 1, CAST(:cap AS integer)) - CAST(:limit AS integer)), "
    "CAST(:longest_wait AS double precision))) END, "
    "updated_at = clock_timestamp() "
    "WHERE t.blocked_until IS NULL OR t.blocked_until <= clock_timestamp() "
    "RETURNING t.consecutive_failures"
)
_LOCK_ACCOUNT: Final = text("SELECT id FROM console.accounts WHERE id = :account_id FOR UPDATE")
# After the lock, in its own statement, so the deadlines are judged at this instant.
_SIGN_IN_STATE: Final = text(
    "SELECT a.password_hash, a.status, a.credential_generation AS generation, "
    "a.must_change_password, "
    "coalesce(a.initial_password_expires_at <= clock_timestamp(), false) AS temporary_expired, "
    "coalesce(k.consecutive_failures, 0) AS failures, "
    "coalesce(k.blocked_until > clock_timestamp(), false) AS account_waits, "
    "coalesce(o.blocked_until > clock_timestamp(), false) AS source_waits "
    "FROM console.accounts a "
    "LEFT JOIN console.sign_in_throttle k ON k.kind = 'account' AND k.key_hash = :account_key "
    "LEFT JOIN console.sign_in_throttle o ON o.kind = 'source' AND o.key_hash = :source_key "
    "WHERE a.id = :account_id"
)
# The console may not delete a throttle row: back to zero is the same.
_CLEAR_ACCOUNT_FAILURES: Final = text(
    "UPDATE console.sign_in_throttle SET consecutive_failures = 0, blocked_until = NULL, "
    "updated_at = clock_timestamp() WHERE kind = 'account' AND key_hash = :account_key"
)
_REVOKE_PRESENTED: Final = text(
    "UPDATE console.sessions SET revoked_at = clock_timestamp(), revoke_reason = :reason "
    "WHERE token_hash = ANY(CAST(:hashes AS character(64)[])) AND revoked_at IS NULL"
)
_INSERT_SESSION: Final = text(
    "INSERT INTO console.sessions (account_id, token_hash, kind, credential_generation, "
    "created_at, idle_expires_at, absolute_expires_at) "
    "SELECT CAST(:account_id AS uuid), CAST(:token_hash AS character(64)), "
    "CAST(:kind AS text), CAST(:generation AS bigint), c.opened_at, "
    "least(c.opened_at + make_interval(secs => CAST(:idle AS double precision)), "
    "c.opened_at + make_interval(secs => CAST(:absolute AS double precision))), "
    "c.opened_at + make_interval(secs => CAST(:absolute AS double precision)) "
    "FROM (SELECT clock_timestamp() AS opened_at) AS c"
)
_INSERT_EVENT: Final = text(
    "INSERT INTO console.security_events "
    "(event_type, account_id, tenant_id, reason_code, correlation_id) "
    "VALUES (:event_type, CAST(:account_id AS uuid), CAST(:tenant_id AS uuid), :reason_code, "
    ":correlation_id)"
)
_REPLACE_HASH: Final = text(
    "UPDATE console.accounts SET password_hash = :new_hash "
    "WHERE id = :account_id AND password_hash = :verified_hash"
)
_PASSWORD_CHECK: Final = text(
    "SELECT a.password_hash, coalesce(k.consecutive_failures, 0) AS failures, "
    "coalesce(k.blocked_until > clock_timestamp(), false) AS account_waits "
    "FROM console.accounts a "
    "LEFT JOIN console.sign_in_throttle k ON k.kind = 'account' AND k.key_hash = :account_key "
    "WHERE a.id = :account_id"
)
# The tenant comes from the account's own row.
_INSERT_PASSWORD_REFUSED: Final = text(
    "INSERT INTO console.security_events "
    "(event_type, account_id, tenant_id, reason_code, correlation_id) "
    "SELECT CAST(:event_type AS text), a.id, a.tenant_id, CAST(:reason_code AS text), "
    "CAST(:correlation_id AS uuid) FROM console.accounts a WHERE a.id = :account_id"
)
_LOCK_SESSION: Final = text("SELECT id FROM console.sessions WHERE id = :session_id FOR UPDATE")
_CHANGE_STATE: Final = text(
    "SELECT a.tenant_id, a.status, a.credential_generation AS generation, "
    "s.revoked_at IS NULL AND s.credential_generation = a.credential_generation "
    "AND s.idle_expires_at > clock_timestamp() AND s.absolute_expires_at > clock_timestamp() "
    "AS session_live, "
    "coalesce(k.consecutive_failures, 0) AS failures, "
    "coalesce(k.blocked_until > clock_timestamp(), false) AS account_waits "
    "FROM console.accounts a JOIN console.sessions s ON s.account_id = a.id "
    "LEFT JOIN console.sign_in_throttle k ON k.kind = 'account' AND k.key_hash = :account_key "
    "WHERE a.id = :account_id AND s.id = :session_id"
)
_CHANGE_PASSWORD: Final = text(
    "UPDATE console.accounts SET password_hash = :password_hash, must_change_password = false, "
    "initial_password_expires_at = NULL, password_changed_at = clock_timestamp(), "
    "credential_generation = credential_generation + 1 WHERE id = :account_id "
    "RETURNING credential_generation"
)
_REVOKE_ALL: Final = text(
    "UPDATE console.sessions SET revoked_at = clock_timestamp(), revoke_reason = :reason "
    "WHERE account_id = :account_id AND revoked_at IS NULL"
)

_WAITS: Final = {"first_wait": FIRST_WAIT_SECONDS, "longest_wait": LONGEST_WAIT_SECONDS}


def _event(
    connection: Connection,
    event: SecurityEvent,
    reason: SignInReason | SessionRevokeReason,
    account_id: uuid.UUID | None,
    tenant_id: uuid.UUID | None,
    correlation_id: uuid.UUID,
) -> None:
    """One row of the append-only history: ids and fixed codes, nothing that was typed."""
    connection.execute(
        _INSERT_EVENT,
        {
            "event_type": event.value,
            "account_id": account_id,
            "tenant_id": tenant_id,
            "reason_code": reason.value,
            "correlation_id": correlation_id,
        },
    )


def _waiting(account_waits: bool, source_waits: bool) -> SignInReason | None:
    if account_waits:
        return SignInReason.ACCOUNT_WAIT
    return SignInReason.SOURCE_WAIT if source_waits else None


def _password_blocked(failures: int, account_waits: bool) -> SignInReason | None:
    """Whether a signed-in person's current password may be checked. The source counter is
    not asked: it is for people who have not signed in."""
    if account_waits:
        return SignInReason.ACCOUNT_WAIT
    return SignInReason.HARD_STOPPED if failures >= HARD_STOP_FAILURES else None


def _count_account_failure(connection: Connection, account_key: str, cap: int) -> bool:
    """Move the account's counter. False: it was blocked already, so nothing was counted."""
    parameters = {**_WAITS, "key": account_key, "limit": ACCOUNT_FAILURE_LIMIT, "cap": cap}
    return connection.execute(_COUNT_ACCOUNT_FAILURE, parameters).one_or_none() is not None


class ConsoleStore:
    def __init__(self, engine: Engine, timeout_seconds: float = READINESS_TIMEOUT_SECONDS):
        self._engine = engine
        self._probe = EngineProbe(engine)
        self._timeout = timeout_seconds

    async def reachable(self) -> bool:
        """`SELECT 1` as `console_app`, answered within the time limit.

        The query runs in a thread, which cannot be stopped: after the limit the answer is
        False and the thread ends on its own."""
        try:
            async with asyncio.timeout(self._timeout):
                await asyncio.to_thread(self._probe.ping)
        except (SQLAlchemyError, TimeoutError) as exc:
            logger.warning("readiness check failed: database: %s", type(exc).__name__)
            return False
        return True

    def _pause(self, point: str) -> None:
        """Where the race tests stop a transaction. Does nothing here."""

    async def _run[T](self, work: Callable[[], T]) -> T:
        try:
            return await asyncio.to_thread(work)
        except SQLAlchemyError as exc:
            logger.error("console database error: %s", type(exc).__name__)
            raise StoreUnavailableError from None

    # --- sessions -------------------------------------------------------------------------

    async def session(self, token_hash: str) -> StoredSession | None:
        return await self._run(lambda: self._session(token_hash))

    def _session(self, token_hash: str) -> StoredSession | None:
        with self._engine.connect() as connection:
            row = connection.execute(_SESSION, {"token_hash": token_hash}).one_or_none()
        if row is None:
            return None
        snapshot = SessionSnapshot(
            kind=SessionKind(row.kind),
            generation=row.generation,
            account_generation=row.account_generation,
            revoked=bool(row.revoked),
            idle_expires_at=row.idle_expires_at,
            absolute_expires_at=row.absolute_expires_at,
            account_status=AccountStatus(row.status),
            must_change_password=bool(row.must_change_password),
            reviewer=ReviewerStanding.JUDGED_BY_GATEWAY,
            now=row.now,
        )
        return StoredSession(row.session_id, row.account_id, row.login_name, snapshot)

    async def extend(self, session_id: uuid.UUID, idle_seconds: int) -> datetime | None:
        """The new idle expiry, or None if it did not move (too soon, or the session ended)."""
        return await self._run(lambda: self._extend(session_id, idle_seconds))

    def _extend(self, session_id: uuid.UUID, idle_seconds: int) -> datetime | None:
        self._pause("extend.before")
        parameters = {
            "session_id": session_id,
            "idle": idle_seconds,
            "interval": SESSION_EXTENSION_INTERVAL_SECONDS,
        }
        with self._engine.begin() as connection:
            connection.execute(_LOCK_SESSION, {"session_id": session_id})
            moved: datetime | None = connection.execute(_EXTEND, parameters).scalar_one_or_none()
            self._pause("extend.before_commit")
        return moved

    async def sign_out(self, session_id: uuid.UUID, correlation_id: uuid.UUID) -> None:
        await self._run(lambda: self._sign_out(session_id, correlation_id))

    def _sign_out(self, session_id: uuid.UUID, correlation_id: uuid.UUID) -> None:
        reason = SessionRevokeReason.SIGN_OUT
        with self._engine.begin() as connection:
            row = connection.execute(
                _SIGN_OUT, {"session_id": session_id, "reason": reason.value}
            ).one_or_none()
            if row is not None:  # None: something else ended it first
                _event(
                    connection,
                    SecurityEvent.SESSION_REVOKED,
                    reason,
                    row.account_id,
                    row.tenant_id,
                    correlation_id,
                )
            self._pause("sign_out.before_commit")

    # --- sign-in --------------------------------------------------------------------------

    async def look_up(self, login: str, keys: ThrottleKeys) -> Lookup:
        return await self._run(lambda: self._look_up(login, keys))

    def _look_up(self, login: str, keys: ThrottleKeys) -> Lookup:
        parameters = {
            "login": login,
            "account_key": keys.account,
            "unknown_login_key": keys.unknown_login,
            "source_key": keys.source,
        }
        with self._engine.connect() as connection:
            row = connection.execute(_LOOK_UP, parameters).one()
        account = None
        if row.account_id is not None:
            account = AccountRow(
                account_id=row.account_id,
                tenant_id=row.tenant_id,
                password_hash=row.password_hash,
                generation=row.generation,
                active=row.status == AccountStatus.ACTIVE.value,
            )
        return Lookup(
            account=account,
            account_key=keys.unknown_login if account is None else keys.account,
            hard_stopped=row.failures >= HARD_STOP_FAILURES,
            waiting=_waiting(row.account_waits, row.source_waits),
        )

    async def record_failure(self, failure: Failure, correlation_id: uuid.UUID) -> bool:
        """Count a failure. False: a limit was crossed meanwhile, so this was a blocked
        request, recorded as such."""
        return await self._run(lambda: self._record_failure(failure, correlation_id))

    def _record_failure(self, failure: Failure, correlation_id: uuid.UUID) -> bool:
        self._pause("failure.before")
        blocked: SignInReason | None = None
        with self._engine.begin() as connection:
            source = {
                **_WAITS,
                "key": failure.source_key,
                "limit": SOURCE_FAILURE_LIMIT,
                "cap": UNVERIFIED_FAILURES_CAP,
                "window": SOURCE_WINDOW_SECONDS,
            }
            if connection.execute(_COUNT_SOURCE_FAILURE, source).one_or_none() is None:
                blocked = SignInReason.SOURCE_WAIT
            elif failure.account_key is not None:
                cap = HARD_STOP_FAILURES if failure.verified else UNVERIFIED_FAILURES_CAP
                if not _count_account_failure(connection, failure.account_key, cap):
                    blocked = SignInReason.ACCOUNT_WAIT
            _event(
                connection,
                SecurityEvent.SIGN_IN_FAILED
                if blocked is None
                else SecurityEvent.SIGN_IN_THROTTLED,
                failure.reason if blocked is None else blocked,
                failure.account_id,
                failure.tenant_id,
                correlation_id,
            )
        return blocked is None

    async def record_waiting(
        self, lookup: Lookup, reason: SignInReason, correlation_id: uuid.UUID
    ) -> None:
        """A request that came during a wait: recorded, never counted."""
        await self._run(lambda: self._record_waiting(lookup, reason, correlation_id))

    def _record_waiting(
        self, lookup: Lookup, reason: SignInReason, correlation_id: uuid.UUID
    ) -> None:
        account = lookup.account
        with self._engine.begin() as connection:
            _event(
                connection,
                SecurityEvent.SIGN_IN_THROTTLED,
                reason,
                None if account is None else account.account_id,
                None if account is None else account.tenant_id,
                correlation_id,
            )

    async def sign_in(
        self, request: SignIn, lifetime: Lifetime, correlation_id: uuid.UUID
    ) -> SessionKind | SignInReason:
        """The kind of the new session, or why there is none. The caller records a refusal:
        nothing is written here then."""
        return await self._run(lambda: self._sign_in(request, lifetime, correlation_id))

    def _sign_in(
        self, request: SignIn, lifetime: Lifetime, correlation_id: uuid.UUID
    ) -> SessionKind | SignInReason:
        account = request.account
        self._pause("sign_in.before")
        with self._engine.begin() as connection:
            connection.execute(_LOCK_ACCOUNT, {"account_id": account.account_id})
            self._pause("sign_in.after_lock")
            row = connection.execute(
                _SIGN_IN_STATE,
                {
                    "account_id": account.account_id,
                    "account_key": request.account_key,
                    "source_key": request.source_key,
                },
            ).one_or_none()
            if (
                row is None
                or row.generation != account.generation
                or row.password_hash != account.password_hash
            ):
                return SignInReason.CREDENTIALS_CHANGED
            if row.status != AccountStatus.ACTIVE.value:
                return SignInReason.ACCOUNT_DISABLED
            waiting = _waiting(row.account_waits, row.source_waits)
            if waiting is not None:
                return waiting
            if row.failures >= HARD_STOP_FAILURES:
                return SignInReason.HARD_STOPPED
            if row.temporary_expired:
                return SignInReason.TEMPORARY_EXPIRED
            kind = SessionKind.PASSWORD_CHANGE if row.must_change_password else SessionKind.FULL
            connection.execute(_CLEAR_ACCOUNT_FAILURES, {"account_key": request.account_key})
            if request.presented_hashes:
                connection.execute(
                    _REVOKE_PRESENTED,
                    {
                        "hashes": list(request.presented_hashes),
                        "reason": SessionRevokeReason.ROTATED.value,
                    },
                )
            self._insert_session(
                connection, account.account_id, request.token_hash, kind, row.generation, lifetime
            )
            _event(
                connection,
                SecurityEvent.SIGN_IN_SUCCEEDED,
                SignInReason.FULL_SESSION
                if kind is SessionKind.FULL
                else SignInReason.PASSWORD_CHANGE_SESSION,
                account.account_id,
                account.tenant_id,
                correlation_id,
            )
            self._pause("sign_in.before_commit")
        return kind

    def _insert_session(
        self,
        connection: Connection,
        account_id: uuid.UUID,
        token_hash: str,
        kind: SessionKind,
        generation: int,
        lifetime: Lifetime,
    ) -> None:
        connection.execute(
            _INSERT_SESSION,
            {
                "account_id": account_id,
                "token_hash": token_hash,
                "kind": kind.value,
                "generation": generation,
                "idle": lifetime.idle_seconds,
                "absolute": lifetime.absolute_seconds,
            },
        )

    async def replace_hash(self, account_id: uuid.UUID, verified: str, new: str) -> None:
        """The rehash after a sign-in: only over the very hash that was verified."""
        await self._run(lambda: self._replace_hash(account_id, verified, new))

    def _replace_hash(self, account_id: uuid.UUID, verified: str, new: str) -> None:
        self._pause("rehash.before")
        parameters = {"account_id": account_id, "verified_hash": verified, "new_hash": new}
        with self._engine.begin() as connection:
            connection.execute(_REPLACE_HASH, parameters)

    # --- password change ------------------------------------------------------------------

    async def password_check(self, account_id: uuid.UUID, account_key: str) -> PasswordCheck | None:
        return await self._run(lambda: self._password_check(account_id, account_key))

    def _password_check(self, account_id: uuid.UUID, account_key: str) -> PasswordCheck | None:
        parameters = {"account_id": account_id, "account_key": account_key}
        with self._engine.connect() as connection:
            row = connection.execute(_PASSWORD_CHECK, parameters).one_or_none()
        if row is None:
            return None
        return PasswordCheck(row.password_hash, _password_blocked(row.failures, row.account_waits))

    async def record_wrong_password(
        self, account_id: uuid.UUID, account_key: str, correlation_id: uuid.UUID
    ) -> bool:
        """Count a checked and wrong current password, like one at the sign-in, for the
        account only. False: a limit was crossed meanwhile, so it is recorded as blocked."""
        return await self._run(
            lambda: self._record_wrong_password(account_id, account_key, correlation_id)
        )

    def _record_wrong_password(
        self, account_id: uuid.UUID, account_key: str, correlation_id: uuid.UUID
    ) -> bool:
        self._pause("wrong_password.before")
        with self._engine.begin() as connection:
            counted = _count_account_failure(connection, account_key, HARD_STOP_FAILURES)
            reason = SignInReason.WRONG_PASSWORD if counted else SignInReason.ACCOUNT_WAIT
            self._password_refused(connection, account_id, reason, correlation_id)
        return counted

    async def record_password_blocked(
        self, account_id: uuid.UUID, reason: SignInReason, correlation_id: uuid.UUID
    ) -> None:
        """A change asked for during a wait or a hard stop: recorded, never counted."""

        def record() -> None:
            with self._engine.begin() as connection:
                self._password_refused(connection, account_id, reason, correlation_id)

        await self._run(record)

    def _password_refused(
        self,
        connection: Connection,
        account_id: uuid.UUID,
        reason: SignInReason,
        correlation_id: uuid.UUID,
    ) -> None:
        connection.execute(
            _INSERT_PASSWORD_REFUSED,
            {
                "event_type": SecurityEvent.PASSWORD_REFUSED.value,
                "account_id": account_id,
                "reason_code": reason.value,
                "correlation_id": correlation_id,
            },
        )

    async def change_password(
        self, change: PasswordChange, lifetime: Lifetime, correlation_id: uuid.UUID
    ) -> ChangeOutcome:
        """CHANGED: the new `full` session exists, and the account's counter is zero again.
        Nothing is written otherwise."""
        return await self._run(lambda: self._change_password(change, lifetime, correlation_id))

    def _change_password(
        self, change: PasswordChange, lifetime: Lifetime, correlation_id: uuid.UUID
    ) -> ChangeOutcome:
        account = {"account_id": change.account_id}
        session = {"session_id": change.session_id}
        key = {"account_key": change.account_key}
        self._pause("change.before")
        with self._engine.begin() as connection:
            connection.execute(_LOCK_ACCOUNT, account)
            connection.execute(_LOCK_SESSION, session)  # against a sign-out at this moment
            self._pause("change.after_locks")
            row = connection.execute(_CHANGE_STATE, {**account, **session, **key}).one_or_none()
            if (
                row is None
                or row.generation != change.generation
                or row.status != AccountStatus.ACTIVE.value
                or not row.session_live
            ):
                return ChangeOutcome.SESSION_ENDED
            if _password_blocked(row.failures, row.account_waits) is not None:
                return ChangeOutcome.BLOCKED
            connection.execute(_CLEAR_ACCOUNT_FAILURES, key)
            generation: int = connection.execute(
                _CHANGE_PASSWORD, {**account, "password_hash": change.password_hash}
            ).scalar_one()
            reason = SessionRevokeReason.PASSWORD_CHANGED
            connection.execute(_REVOKE_ALL, {**account, "reason": reason.value})
            self._insert_session(
                connection,
                change.account_id,
                change.token_hash,
                SessionKind.FULL,
                generation,
                lifetime,
            )
            _event(
                connection,
                SecurityEvent.PASSWORD_CHANGED,
                reason,
                change.account_id,
                row.tenant_id,
                correlation_id,
            )
        return ChangeOutcome.CHANGED


def console_store(settings: Settings) -> ConsoleStore:
    """The store of the running console. Connects on first use, not here."""
    return ConsoleStore(build_console_engine(settings))
