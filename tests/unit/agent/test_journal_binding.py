"""TASK-035 (post-release review PR-01, acceptance item 2; ADR-003 Amendment 6): the
journal is bound to the gateway it was created for, and version-1 journals migrate.

- Schema version 2 (`user_version`): a one-row, append-only `journal_binding` table with
  the gateway base URL (normalized: lowercase, no trailing `/`);
  `intent_events` accepts the new status NEEDS_RECONCILIATION.
- A new journal records the URL it is opened with; the same URL opens it again; another
  URL is refused with `JournalBindingError` (`journal is bound to a different gateway`)
  before anything is read or sent, and the lock is released.
- A version-1 journal (TASK-029 to TASK-034) is migrated on its first open, in one
  transaction: every row is kept byte for byte, the event sequence continues, the
  append-only triggers hold, and the URL it is opened with is recorded.
- The agent key is **not** bound (a revoked key is replaced by a new key for the same
  agent and recovery must then succeed; the agent-identity binding is a follow-up).
"""

import sqlite3
from pathlib import Path

import pytest
from agentguard_agent import journal as journal_module
from agentguard_agent.journal import (
    SCHEMA_VERSION,
    Journal,
    JournalBindingError,
    JournalStatus,
    JournalVersionError,
    binding_url,
)

from tests.unit.agent.support import JOURNAL_NAME, Clock, open_journal
from tests.unit.gateway_fakes import BASE_URL, ORDER_ID

OTHER_URL = "http://other-gateway.invalid"
BODY = b'{"tool":"refund.create","version":1,"arguments":{"order_id":"x","amount_minor":7}}'

# The version-1 schema exactly as TASK-029 shipped it (`git show 6bd32f6:examples/agent/
# agentguard_agent/journal.py`, SCHEMA): a literal copy, so the migration is tested
# against the real old shape, not against the module's own constants.
_V1_STATUSES = (
    "'PENDING_SEND', 'RECORDED', 'OPERATOR_NEEDED', 'NOT_CONFIRMED', 'CONFLICT', "
    "'REJECTED', 'EXCEPTION'"
)
_V1_RAISE = "SELECT RAISE(ABORT, 'append-only journal')"
V1_SCHEMA = (
    "CREATE TABLE intents ( intent_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE,"
    " order_id TEXT NOT NULL, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL,"
    " body BLOB NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL) STRICT",
    "CREATE TABLE intent_events ( seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    " intent_id TEXT NOT NULL REFERENCES intents (intent_id), at TEXT NOT NULL,"
    f" status TEXT NOT NULL CHECK (status IN ({_V1_STATUSES})), state TEXT,"
    " reason_code TEXT, cause TEXT) STRICT",
    f"CREATE TRIGGER intents_no_update BEFORE UPDATE ON intents BEGIN {_V1_RAISE}; END",
    f"CREATE TRIGGER intents_no_delete BEFORE DELETE ON intents BEGIN {_V1_RAISE}; END",
    f"CREATE TRIGGER intent_events_no_update BEFORE UPDATE ON intent_events BEGIN {_V1_RAISE}; END",
    f"CREATE TRIGGER intent_events_no_delete BEFORE DELETE ON intent_events BEGIN {_V1_RAISE}; END",
    "PRAGMA user_version = 1",
)
_V1_INTENTS = (
    ("i-1", "intent-" + "1" * 32, ORDER_ID, 1_000, "EUR", BODY, "r1", "2026-12-11T10:00:00Z"),
    (
        "i-2",
        "intent-" + "2" * 32,
        ORDER_ID,
        2_000,
        "EUR",
        BODY + b" ",
        "r2",
        "2026-12-11T10:01:00Z",
    ),
)
_V1_EVENTS = (
    (1, "i-1", "2026-12-11T10:00:00Z", "PENDING_SEND", None, None, None),
    (2, "i-2", "2026-12-11T10:01:00Z", "PENDING_SEND", None, None, None),
    (3, "i-1", "2026-12-11T10:02:00Z", "NOT_CONFIRMED", None, None, "TIMEOUT"),
    (4, "i-2", "2026-12-11T10:03:00Z", "RECORDED", "SUCCEEDED", "R_CODE", None),
)


def _raw(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path, timeout=0, isolation_level=None)


def _make_v1(path: Path) -> None:
    with _raw(path) as raw:
        for statement in V1_SCHEMA:
            raw.execute(statement)
        raw.executemany("INSERT INTO intents VALUES (?, ?, ?, ?, ?, ?, ?, ?)", _V1_INTENTS)
        raw.executemany("INSERT INTO intent_events VALUES (?, ?, ?, ?, ?, ?, ?)", _V1_EVENTS)
    # `with` on a connection commits; isolation_level=None autocommits anyway.


def _rows(path: Path) -> tuple[list[tuple[object, ...]], list[tuple[object, ...]]]:
    with _raw(path) as raw:
        intents = raw.execute("SELECT * FROM intents ORDER BY rowid").fetchall()
        events = raw.execute("SELECT * FROM intent_events ORDER BY seq").fetchall()
    return intents, events


# --- the binding ------------------------------------------------------------------------------


def test_the_schema_version_is_2_with_the_binding_table(tmp_path: Path) -> None:
    open_journal(tmp_path).close()
    with _raw(tmp_path / JOURNAL_NAME) as raw:
        columns = [row[1] for row in raw.execute("PRAGMA table_info(journal_binding)")]
        rows = raw.execute("SELECT id, gateway_url FROM journal_binding").fetchall()
        version = raw.execute("PRAGMA user_version").fetchone()[0]
    assert columns == ["id", "gateway_url"]
    assert rows == [(1, BASE_URL)]
    assert version == SCHEMA_VERSION == 2


def test_the_same_url_opens_again(tmp_path: Path) -> None:
    open_journal(tmp_path).close()
    journal = open_journal(tmp_path)
    assert journal.gateway_url == BASE_URL
    journal.close()


@pytest.mark.parametrize("variant", [BASE_URL + "/", BASE_URL.upper(), "HTTP://Gateway.Invalid/"])
def test_equivalent_spellings_of_the_url_are_the_same_gateway(tmp_path: Path, variant: str) -> None:
    open_journal(tmp_path).close()
    Journal(tmp_path / JOURNAL_NAME, gateway_url=variant).close()


def test_binding_url_normalizes_case_and_one_trailing_slash() -> None:
    assert binding_url("HTTP://App:8000/") == "http://app:8000"
    assert binding_url("http://app:8000") == "http://app:8000"


@pytest.mark.parametrize("bad", ["", "   ", "/"])
def test_an_empty_url_is_refused_before_opening(tmp_path: Path, bad: str) -> None:
    with pytest.raises(ValueError):
        Journal(tmp_path / JOURNAL_NAME, gateway_url=bad)
    assert not (tmp_path / JOURNAL_NAME).exists()


@pytest.mark.parametrize("other", [OTHER_URL, "https://gateway.invalid", BASE_URL + ":8000"])
def test_another_gateway_is_refused_and_nothing_changes(tmp_path: Path, other: str) -> None:
    journal = open_journal(tmp_path)
    journal.create_intent(
        idempotency_key="intent-" + "a" * 32,
        order_id=ORDER_ID,
        amount_minor=1_000,
        currency="EUR",
        body=BODY,
        reason="r",
    )
    journal.close()
    before = _rows(tmp_path / JOURNAL_NAME)
    with pytest.raises(JournalBindingError) as caught:
        Journal(tmp_path / JOURNAL_NAME, gateway_url=other)
    assert str(caught.value) == "journal is bound to a different gateway"
    assert other not in str(caught.value) and BASE_URL not in str(caught.value)
    assert _rows(tmp_path / JOURNAL_NAME) == before
    open_journal(tmp_path).close()  # refused, and the lock was released


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE journal_binding SET gateway_url = 'http://evil.invalid'",
        "DELETE FROM journal_binding",
    ],
)
def test_the_binding_is_append_only(tmp_path: Path, statement: str) -> None:
    open_journal(tmp_path).close()
    with _raw(tmp_path / JOURNAL_NAME) as raw:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            raw.execute(statement)
        assert raw.execute("SELECT gateway_url FROM journal_binding").fetchall() == [(BASE_URL,)]


def test_a_second_binding_row_is_refused(tmp_path: Path) -> None:
    open_journal(tmp_path).close()
    with _raw(tmp_path / JOURNAL_NAME) as raw, pytest.raises(sqlite3.IntegrityError):
        raw.execute("INSERT INTO journal_binding VALUES (2, 'http://evil.invalid')")


def test_a_version_2_journal_without_its_binding_row_is_refused(tmp_path: Path) -> None:
    open_journal(tmp_path).close()
    with _raw(tmp_path / JOURNAL_NAME) as raw:
        raw.execute("DROP TRIGGER journal_binding_no_delete")
        raw.execute("DELETE FROM journal_binding")
    with pytest.raises(JournalVersionError):
        open_journal(tmp_path)


def test_the_agent_key_is_not_part_of_the_binding(tmp_path: Path) -> None:
    open_journal(tmp_path).close()
    with _raw(tmp_path / JOURNAL_NAME) as raw:
        schema = " ".join(row[0] for row in raw.execute("SELECT sql FROM sqlite_master") if row[0])
    assert "key_hash" not in schema and "agent_key" not in schema


# --- the version-1 migration -----------------------------------------------------------------


def test_a_version_1_journal_is_migrated_keeping_every_row(tmp_path: Path) -> None:
    path = tmp_path / JOURNAL_NAME
    _make_v1(path)
    before = _rows(path)
    journal = Journal(path, gateway_url=BASE_URL, clock=Clock())
    assert journal.gateway_url == BASE_URL
    # Every row byte for byte; the current statuses unchanged.
    assert [i.body for i in journal.intents()] == [BODY, BODY + b" "]
    assert journal.current("i-1").status is JournalStatus.NOT_CONFIRMED
    assert journal.ever_uncertain("i-1")
    assert not journal.is_unresolved("i-2")
    # The new status is accepted and the sequence continues.
    event = journal.append("i-1", JournalStatus.NEEDS_RECONCILIATION, cause="HTTP_401")
    assert event.seq == 5
    journal.close()
    intents, events = _rows(path)
    assert (intents, events[:4]) == before
    with _raw(path) as raw:
        assert raw.execute("PRAGMA user_version").fetchone() == (2,)
        assert raw.execute("SELECT gateway_url FROM journal_binding").fetchall() == [(BASE_URL,)]
        for statement in ("UPDATE intent_events SET cause = NULL", "DELETE FROM intent_events"):
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                raw.execute(statement)
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            raw.execute("DELETE FROM intents")
        with pytest.raises(sqlite3.IntegrityError):  # the status CHECK still holds
            raw.execute(
                "INSERT INTO intent_events (intent_id, at, status) VALUES ('i-1', 'x', 'X')"
            )
        raw.execute("PRAGMA foreign_keys=ON")
        with pytest.raises(sqlite3.IntegrityError):  # the foreign key still holds
            raw.execute(
                "INSERT INTO intent_events (intent_id, at, status)"
                " VALUES ('nope', 'x', 'EXCEPTION')"
            )


def test_a_migrated_journal_is_then_bound_to_that_url(tmp_path: Path) -> None:
    path = tmp_path / JOURNAL_NAME
    _make_v1(path)
    Journal(path, gateway_url=BASE_URL).close()
    with pytest.raises(JournalBindingError):
        Journal(path, gateway_url=OTHER_URL)
    Journal(path, gateway_url=BASE_URL).close()


def test_a_failed_migration_leaves_the_version_1_journal_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / JOURNAL_NAME
    _make_v1(path)
    before = _rows(path)
    monkeypatch.setattr(journal_module, "INSERT_BINDING", "INSERT INTO no_such_table VALUES (1)")
    with pytest.raises(sqlite3.OperationalError):
        Journal(path, gateway_url=BASE_URL)
    monkeypatch.undo()
    with _raw(path) as raw:
        assert raw.execute("PRAGMA user_version").fetchone() == (1,)
        tables = {row[0] for row in raw.execute("SELECT name FROM sqlite_master")}
    assert "journal_binding" not in tables
    assert _rows(path) == before


def test_a_version_1_file_of_another_shape_is_refused(tmp_path: Path) -> None:
    path = tmp_path / JOURNAL_NAME
    with _raw(path) as raw:
        raw.execute("CREATE TABLE something (x)")
        raw.execute("PRAGMA user_version = 1")
    with pytest.raises(JournalVersionError):
        Journal(path, gateway_url=BASE_URL)


def test_an_unknown_version_is_still_refused(tmp_path: Path) -> None:
    open_journal(tmp_path).close()
    with _raw(tmp_path / JOURNAL_NAME) as raw:
        raw.execute("PRAGMA user_version = 3")
    with pytest.raises(JournalVersionError):
        open_journal(tmp_path)
