"""The append-only SQLite intent journal (ADR-003 D4, Amendments 1 and 6).

Three tables whose rows are never updated or deleted (BEFORE UPDATE / BEFORE DELETE
triggers `RAISE(ABORT, …)`):
- `intents`: one row per intent: `intent_id` (a local UUID), `idempotency_key` (UNIQUE),
  `order_id`, `amount_minor`, `currency`, `body` (a BLOB: the exact bytes sent on the
  wire), `reason` (the model's free text: stored, never sent, never logged),
  `created_at`;
- `intent_events`: the intent's status log: `seq`, `intent_id`, `at`, `status`, the
  gateway's `state` and `reason_code` when known, and `cause` (`NotConfirmed.cause`,
  the problem code of a `Conflict` or `Rejected`, or an exception's type name only);
- `journal_binding` (TASK-035, schema version 2): exactly one row (`id` 1), the gateway
  base URL the journal was created for (`binding_url`: lowercase, no trailing `/`).

The current status of an intent is its last event by `seq`. Finality (`is_final`):
RECORDED with a final gateway state, CONFLICT and REJECTED are final; PENDING_SEND,
RECORDED + PENDING_APPROVAL, OPERATOR_NEEDED, NOT_CONFIRMED, EXCEPTION and
NEEDS_RECONCILIATION are not.

Sticky uncertainty (TASK-035, post-release review PR-01): `ever_uncertain(intent_id)` is
true once any event of the intent says a send may have created the request without a
final answer the journal trusts (`UNCERTAIN_STATUSES`, or RECORDED with a state that is
not final). It is derived from the append-only events, so it survives every later event
and every restart. NEEDS_RECONCILIATION is the orchestrator's record of a rejection or a
conflict that arrived after such uncertainty: not final, resent by recovery.

The binding (TASK-035): the constructor takes the gateway URL. A new file records it; a
file bound to another URL is refused with `JournalBindingError` before anything else is
read (the agent's entry point exits 2). A version-1 file (TASK-029 to TASK-034) is
migrated on its first open, in the opening transaction: `intent_events` is rebuilt with
the new status in its CHECK (every row copied byte for byte, `seq` kept, the sequence
continues), the triggers recreated, the binding row inserted with the URL it is opened
with, `user_version` set to 2. A failure rolls all of it back. The agent key is **not**
bound: a revoked key is replaced by a new key for the same agent and recovery must then
succeed (agent-identity binding is an open follow-up, ADR-003 Amendment 6).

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

SCHEMA_VERSION: Final = 2
# The schema a version-1 file has (TASK-029 to TASK-034): its objects, by type and name.
_V1_OBJECTS: Final = frozenset(
    {
        ("table", "intents"),
        ("table", "intent_events"),
        ("trigger", "intents_no_update"),
        ("trigger", "intents_no_delete"),
        ("trigger", "intent_events_no_update"),
        ("trigger", "intent_events_no_delete"),
    }
)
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
    NEEDS_RECONCILIATION = "NEEDS_RECONCILIATION"  # TASK-035: never final


# A send ended without a final answer the journal trusts: the request may exist.
UNCERTAIN_STATUSES: Final = frozenset(
    {
        JournalStatus.NOT_CONFIRMED,
        JournalStatus.EXCEPTION,
        JournalStatus.OPERATOR_NEEDED,
        JournalStatus.NEEDS_RECONCILIATION,
    }
)


def is_final(status: JournalStatus, state: str | None) -> bool:
    if status in (JournalStatus.CONFLICT, JournalStatus.REJECTED):
        return True
    return status is JournalStatus.RECORDED and state in FINAL_GATEWAY_STATES


def is_uncertain(status: JournalStatus, state: str | None) -> bool:
    """Whether an event says the request may exist without a trusted final outcome."""
    if status in UNCERTAIN_STATUSES:
        return True
    return status is JournalStatus.RECORDED and state not in FINAL_GATEWAY_STATES


def binding_url(gateway_url: str) -> str:
    """The form of the gateway base URL the journal is bound to: lowercase (the scheme
    and the host are case-insensitive; the configuration allows no path) and without a
    trailing `/`. An empty result is refused."""
    if not isinstance(gateway_url, str):
        raise TypeError("gateway_url must be a str")
    normalized = gateway_url.strip().lower().removesuffix("/")
    if not normalized:
        raise ValueError("gateway_url must not be empty")
    return normalized


class JournalError(Exception):
    """A fixed message; never a path, a key or row data."""


class JournalLockedError(JournalError):
    def __init__(self) -> None:
        super().__init__("journal is in use by another process")


class JournalVersionError(JournalError):
    def __init__(self) -> None:
        super().__init__("journal schema version is not supported")


class JournalBindingError(JournalError):
    """The journal was created for another gateway (TASK-035). Never names either URL."""

    def __init__(self) -> None:
        super().__init__("journal is bound to a different gateway")


_STATUSES = ", ".join(f"'{status.value}'" for status in JournalStatus)
_APPEND_ONLY = "SELECT RAISE(ABORT, 'append-only journal')"


def _no_change(table: str) -> tuple[str, str]:
    """The two append-only triggers of `table`."""
    return (
        f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table} BEGIN {_APPEND_ONLY}; END",
        f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} BEGIN {_APPEND_ONLY}; END",
    )


def _events_table(name: str) -> str:
    return (
        f"CREATE TABLE {name} ("
        " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
        " intent_id TEXT NOT NULL REFERENCES intents (intent_id),"
        " at TEXT NOT NULL,"
        f" status TEXT NOT NULL CHECK (status IN ({_STATUSES})),"
        " state TEXT,"
        " reason_code TEXT,"
        " cause TEXT"
        ") STRICT"
    )


_BINDING: Final = (
    "CREATE TABLE journal_binding ("
    " id INTEGER PRIMARY KEY CHECK (id = 1),"
    " gateway_url TEXT NOT NULL"
    ") STRICT",
    *_no_change("journal_binding"),
)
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
    _events_table("intent_events"),
    *_no_change("intents"),
    *_no_change("intent_events"),
    *_BINDING,
)
# Version 1 -> 2 (TASK-035): rebuild `intent_events` for the new status CHECK, keeping
# every row and its `seq`; then the binding table. Run in the opening transaction.
MIGRATE_V1: Final = (
    "DROP TRIGGER intent_events_no_update",
    "DROP TRIGGER intent_events_no_delete",
    _events_table("intent_events_v2"),
    "INSERT INTO intent_events_v2 (seq, intent_id, at, status, state, reason_code, cause)"
    " SELECT seq, intent_id, at, status, state, reason_code, cause FROM intent_events"
    " ORDER BY seq",
    "DROP TABLE intent_events",
    "ALTER TABLE intent_events_v2 RENAME TO intent_events",
    *_no_change("intent_events"),
    *_BINDING,
)
INSERT_BINDING: Final = "INSERT INTO journal_binding (id, gateway_url) VALUES (1, ?)"
SELECT_BINDING: Final = "SELECT gateway_url FROM journal_binding"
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


def _objects(connection: sqlite3.Connection) -> frozenset[tuple[str, str]]:
    """The file's own tables and triggers (SQLite's internal objects left out)."""
    rows = connection.execute(
        "SELECT type, name FROM sqlite_master WHERE type IN ('table', 'trigger', 'view', 'index')"
        " AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return frozenset((str(kind), str(name)) for kind, name in rows)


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
        self,
        path: Path | str,
        *,
        gateway_url: str,
        clock: Callable[[], datetime.datetime] = utc_now,
    ) -> None:
        self._clock = clock
        self._gateway_url = binding_url(gateway_url)  # refused before the file is opened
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

    def _prepare(self, connection: sqlite3.Connection) -> None:
        """Create, migrate or check the schema, then check the binding (TASK-035); in
        the opening transaction, so a refusal or a failure changes nothing."""
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == 0 and _objects(connection) == frozenset():
            self._run(connection, SCHEMA)
        elif version == 1 and _objects(connection) == _V1_OBJECTS:
            self._run(connection, MIGRATE_V1)
        elif version != SCHEMA_VERSION:
            raise JournalVersionError()
        rows = connection.execute(SELECT_BINDING).fetchall()
        if len(rows) != 1 or not isinstance(rows[0][0], str):
            raise JournalVersionError()
        if rows[0][0] != self._gateway_url:
            raise JournalBindingError()

    def _run(self, connection: sqlite3.Connection, statements: tuple[str, ...]) -> None:
        """Create or migrate to the current version, and bind the URL."""
        for statement in statements:
            connection.execute(statement)
        connection.execute(INSERT_BINDING, (self._gateway_url,))
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    @property
    def gateway_url(self) -> str:
        """The gateway base URL this journal is bound to (normalized)."""
        return self._gateway_url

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

    def ever_uncertain(self, intent_id: str) -> bool:
        """Whether any event of the intent says a send may have created the request
        without a trusted final answer (`is_uncertain`). Sticky: derived from the
        append-only events, it never becomes false again (TASK-035, PR-01)."""
        return any(is_uncertain(e.status, e.state) for e in self.events(intent_id))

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
