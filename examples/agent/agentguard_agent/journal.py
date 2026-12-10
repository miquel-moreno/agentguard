"""The append-only SQLite intent journal (ADR-003 D4, Amendment 1).

Two tables whose rows are never updated or deleted (BEFORE UPDATE / BEFORE DELETE
triggers `RAISE(ABORT, …)`):
- `intents`: one row per intent: `intent_id` (a local UUID), `idempotency_key` (UNIQUE),
  `order_id`, `amount_minor`, `currency`, `body` (a BLOB: the exact bytes sent on the
  wire), `reason` (the model's free text: stored, never sent, never logged),
  `created_at`;
- `intent_events`: the intent's status log: `seq`, `intent_id`, `at`, `status`, the
  gateway's `state` and `reason_code` when known, and `cause` (`NotConfirmed.cause`,
  the problem code of a `Conflict` or `Rejected`, or an exception's type name only).

The current status of an intent is its last event by `seq`. Finality (`is_final`):
RECORDED with a final gateway state, CONFLICT and REJECTED are final; PENDING_SEND,
RECORDED + PENDING_APPROVAL, OPERATOR_NEEDED, NOT_CONFIRMED and EXCEPTION are not.

The connection: `synchronous=FULL`, `foreign_keys=ON`, `locking_mode=EXCLUSIVE`, and the
lock is taken at open (`BEGIN IMMEDIATE` / `COMMIT`, busy timeout 0), so a second
orchestrator on the same file fails at once with `JournalLockedError`. The schema version is
SQLite's `user_version`; any other version, or a foreign file, is refused
(`JournalVersionError`). The path is a constructor parameter and the clock is injectable
(UTC ISO-8601 timestamps). The journal holds no credential and no response body.
"""

import datetime
import sqlite3
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

from agentguard.domain.actions import FINAL_STATES

SCHEMA_VERSION: Final = 1
PENDING_APPROVAL: Final = "PENDING_APPROVAL"
# The gateway states after which nothing can change (the API's own set, ADR-003 D4).
FINAL_GATEWAY_STATES: Final = frozenset(state.value for state in FINAL_STATES)


class JournalStatus(StrEnum):
    PENDING_SEND = "PENDING_SEND"
    RECORDED = "RECORDED"
    OPERATOR_NEEDED = "OPERATOR_NEEDED"
    NOT_CONFIRMED = "NOT_CONFIRMED"
    CONFLICT = "CONFLICT"
    REJECTED = "REJECTED"
    EXCEPTION = "EXCEPTION"


def is_final(status: JournalStatus, state: str | None) -> bool:
    if status in (JournalStatus.CONFLICT, JournalStatus.REJECTED):
        return True
    return status is JournalStatus.RECORDED and state in FINAL_GATEWAY_STATES


class JournalError(Exception):
    """A fixed message; never a path, a key or row data."""


class JournalLockedError(JournalError):
    def __init__(self) -> None:
        super().__init__("journal is in use by another process")


class JournalVersionError(JournalError):
    def __init__(self) -> None:
        super().__init__("journal schema version is not supported")


_STATUSES = ", ".join(f"'{status.value}'" for status in JournalStatus)
_APPEND_ONLY = "SELECT RAISE(ABORT, 'append-only journal')"
SCHEMA: Final = (
    "CREATE TABLE intents ("
    " intent_id TEXT PRIMARY KEY,"
    " idempotency_key TEXT NOT NULL UNIQUE,"
    " order_id TEXT NOT NULL,"
    " amount_minor INTEGER NOT NULL,"
    " currency TEXT NOT NULL,"
    " body BLOB NOT NULL,"
    " reason TEXT NOT NULL,"
    " created_at TEXT NOT NULL"
    ") STRICT",
    "CREATE TABLE intent_events ("
    " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    " intent_id TEXT NOT NULL REFERENCES intents (intent_id),"
    " at TEXT NOT NULL,"
    f" status TEXT NOT NULL CHECK (status IN ({_STATUSES})),"
    " state TEXT,"
    " reason_code TEXT,"
    " cause TEXT"
    ") STRICT",
    f"CREATE TRIGGER intents_no_update BEFORE UPDATE ON intents BEGIN {_APPEND_ONLY}; END",
    f"CREATE TRIGGER intents_no_delete BEFORE DELETE ON intents BEGIN {_APPEND_ONLY}; END",
    "CREATE TRIGGER intent_events_no_update BEFORE UPDATE ON intent_events "
    f"BEGIN {_APPEND_ONLY}; END",
    "CREATE TRIGGER intent_events_no_delete BEFORE DELETE ON intent_events "
    f"BEGIN {_APPEND_ONLY}; END",
    f"PRAGMA user_version = {SCHEMA_VERSION}",
)
INSERT_INTENT: Final = (
    "INSERT INTO intents (intent_id, idempotency_key, order_id, amount_minor, currency,"
    " body, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
)
INSERT_EVENT: Final = (
    "INSERT INTO intent_events (intent_id, at, status, state, reason_code, cause)"
    " VALUES (?, ?, ?, ?, ?, ?)"
)
SELECT_INTENT: Final = (
    "SELECT intent_id, idempotency_key, order_id, amount_minor, currency, body, reason,"
    " created_at FROM intents WHERE intent_id = ?"
)
SELECT_INTENTS: Final = (
    "SELECT intent_id, idempotency_key, order_id, amount_minor, currency, body, reason,"
    " created_at FROM intents ORDER BY rowid"
)
SELECT_EVENTS: Final = (
    "SELECT seq, intent_id, at, status, state, reason_code, cause FROM intent_events"
    " WHERE intent_id = ? ORDER BY seq"
)


@dataclass(frozen=True, slots=True)
class Intent:
    intent_id: str
    idempotency_key: str
    order_id: str
    amount_minor: int
    currency: str
    body: bytes
    reason: str
    created_at: str


@dataclass(frozen=True, slots=True)
class IntentEvent:
    seq: int
    intent_id: str
    at: str
    status: JournalStatus
    state: str | None
    reason_code: str | None
    cause: str | None


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def _intent(row: tuple[object, ...]) -> Intent:
    intent_id, key, order_id, amount, currency, body, reason, created_at = row
    if not (
        isinstance(intent_id, str)
        and isinstance(key, str)
        and isinstance(order_id, str)
        and type(amount) is int
        and isinstance(currency, str)
        and type(body) is bytes
        and isinstance(reason, str)
        and isinstance(created_at, str)
    ):
        raise JournalError("journal row has an unexpected type")
    return Intent(intent_id, key, order_id, amount, currency, body, reason, created_at)


def _optional(value: object) -> str | None:
    if value is None or isinstance(value, str):
        return value
    raise JournalError("journal row has an unexpected type")


def _event(row: tuple[object, ...]) -> IntentEvent:
    seq, intent_id, at, status, state, reason_code, cause = row
    if not (
        type(seq) is int
        and isinstance(intent_id, str)
        and isinstance(at, str)
        and isinstance(status, str)
    ):
        raise JournalError("journal row has an unexpected type")
    return IntentEvent(
        seq,
        intent_id,
        at,
        JournalStatus(status),
        _optional(state),
        _optional(reason_code),
        _optional(cause),
    )


class Journal:
    def __init__(
        self, path: Path | str, *, clock: Callable[[], datetime.datetime] = utc_now
    ) -> None:
        self._clock = clock
        # isolation_level=None: no implicit transactions; every write is an explicit one.
        connection = sqlite3.connect(path, timeout=0, isolation_level=None)
        try:
            try:
                connection.execute("PRAGMA locking_mode=EXCLUSIVE")
                connection.execute("PRAGMA synchronous=FULL")
                connection.execute("PRAGMA foreign_keys=ON")
                connection.execute("BEGIN IMMEDIATE")  # takes the lock now, kept until close
            except sqlite3.OperationalError as error:
                if error.sqlite_errorcode in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                    raise JournalLockedError() from None
                raise
            try:
                self._prepare(connection)
                connection.execute("COMMIT")
            except BaseException:
                connection.execute("ROLLBACK")
                raise
        except BaseException:
            connection.close()
            raise
        self._connection = connection

    @staticmethod
    def _prepare(connection: sqlite3.Connection) -> None:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == SCHEMA_VERSION:
            return
        objects = connection.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
        if version != 0 or objects != 0:
            raise JournalVersionError()
        for statement in SCHEMA:
            connection.execute(statement)

    def close(self) -> None:
        self._connection.close()

    def settings(self) -> Mapping[str, object]:
        """The connection settings that matter for durability and exclusivity."""
        execute = self._connection.execute
        return {
            "synchronous": execute("PRAGMA synchronous").fetchone()[0],
            "foreign_keys": execute("PRAGMA foreign_keys").fetchone()[0],
            "locking_mode": execute("PRAGMA locking_mode").fetchone()[0],
        }

    def _now(self) -> str:
        now = self._clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("the journal clock must be timezone-aware")
        return now.astimezone(datetime.UTC).isoformat(timespec="microseconds")

    def _write(self, *statements: tuple[str, tuple[object, ...]]) -> None:
        """Run `statements` in one transaction, committed before returning."""
        connection = self._connection
        connection.execute("BEGIN IMMEDIATE")
        try:
            for sql, parameters in statements:
                connection.execute(sql, parameters)
            connection.execute("COMMIT")
        except BaseException:
            connection.execute("ROLLBACK")
            raise

    def create_intent(
        self,
        *,
        idempotency_key: str,
        order_id: str,
        amount_minor: int,
        currency: str,
        body: bytes,
        reason: str,
    ) -> Intent:
        """Insert the intent and its PENDING_SEND event in one committed transaction;
        returns the intent as read back from the journal."""
        if type(body) is not bytes:
            raise TypeError("body must be bytes")
        intent_id = str(uuid.uuid4())
        at = self._now()
        self._write(
            (
                INSERT_INTENT,
                (intent_id, idempotency_key, order_id, amount_minor, currency, body, reason, at),
            ),
            (INSERT_EVENT, (intent_id, at, JournalStatus.PENDING_SEND.value, None, None, None)),
        )
        return self.intent(intent_id)

    def append(
        self,
        intent_id: str,
        status: JournalStatus,
        *,
        state: str | None = None,
        reason_code: str | None = None,
        cause: str | None = None,
    ) -> IntentEvent:
        """Append one outcome event (committed before returning) and return it."""
        if not isinstance(status, JournalStatus) or status is JournalStatus.PENDING_SEND:
            raise ValueError("PENDING_SEND is written only with the intent")
        self._write(
            (INSERT_EVENT, (intent_id, self._now(), status.value, state, reason_code, cause))
        )
        return self.current(intent_id)

    def intent(self, intent_id: str) -> Intent:
        row = self._connection.execute(SELECT_INTENT, (intent_id,)).fetchone()
        if row is None:
            raise KeyError("unknown intent")
        return _intent(row)

    def intents(self) -> list[Intent]:
        """Every intent, oldest first (insertion order)."""
        return [_intent(row) for row in self._connection.execute(SELECT_INTENTS).fetchall()]

    def events(self, intent_id: str) -> list[IntentEvent]:
        rows = self._connection.execute(SELECT_EVENTS, (intent_id,)).fetchall()
        return [_event(row) for row in rows]

    def current(self, intent_id: str) -> IntentEvent:
        """The intent's last event by `seq`: its current status."""
        events = self.events(intent_id)
        if not events:
            raise KeyError("unknown intent")
        return events[-1]

    def is_unresolved(self, intent_id: str) -> bool:
        event = self.current(intent_id)
        return not is_final(event.status, event.state)

    def unresolved(self) -> list[Intent]:
        """Every non-final intent, oldest first."""
        return [i for i in self.intents() if self.is_unresolved(i.intent_id)]

    def has_unresolved(self, order_id: str, amount_minor: int, currency: str) -> bool:
        """Whether any non-final intent exists for this (order, amount, currency)."""
        return any(
            (i.order_id, i.amount_minor, i.currency) == (order_id, amount_minor, currency)
            for i in self.unresolved()
        )
