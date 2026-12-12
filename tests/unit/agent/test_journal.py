"""TASK-029 §4.5: the append-only SQLite intent journal (ADR-003 D4).

Two tables, `intents` and `intent_events`, whose rows are never updated or deleted
(BEFORE UPDATE / BEFORE DELETE triggers raise); `idempotency_key` UNIQUE; the intent and
its PENDING_SEND event in one transaction committed before `create_intent` returns; the
current status is the last event by `seq`; `synchronous=FULL`, `foreign_keys=ON`,
`locking_mode=EXCLUSIVE` with the lock taken at open, so a second open fails fast; a
schema version (`user_version`) that refuses an unknown version.
"""

import datetime
import sqlite3
import time
from pathlib import Path

import pytest
from agentguard_agent import journal as journal_module
from agentguard_agent.journal import (
    FINAL_GATEWAY_STATES,
    SCHEMA_VERSION,
    Journal,
    JournalLockedError,
    JournalStatus,
    JournalVersionError,
    is_final,
)

from agentguard.client.intent import ANSWER_STATES, OPERATOR_STATES
from tests.unit.agent.support import JOURNAL_NAME, REASON, Clock, open_journal
from tests.unit.gateway_fakes import BASE_URL, ORDER_ID

KEY = "intent-0123456789abcdef0123456789abcdef"
BODY = b'{"tool":"refund.create","version":1,"arguments":{"order_id":"x","amount_minor":1000}}'


def _create(journal: Journal, key: str = KEY, amount: int = 1_000) -> str:
    intent = journal.create_intent(
        idempotency_key=key,
        order_id=ORDER_ID,
        amount_minor=amount,
        currency="EUR",
        body=BODY,
        reason=REASON,
    )
    return intent.intent_id


def _raw(path: Path) -> sqlite3.Connection:
    """A plain connection to a closed journal file (no class code involved)."""
    return sqlite3.connect(path, timeout=0, isolation_level=None)


# --- schema ---------------------------------------------------------------------------------


def test_the_tables_have_exactly_the_adr_columns(tmp_path: Path) -> None:
    open_journal(tmp_path).close()
    with _raw(tmp_path / JOURNAL_NAME) as raw:
        intents = [row[1] for row in raw.execute("PRAGMA table_info(intents)")]
        events = [row[1] for row in raw.execute("PRAGMA table_info(intent_events)")]
        version = raw.execute("PRAGMA user_version").fetchone()[0]
    assert intents == [
        "intent_id",
        "idempotency_key",
        "order_id",
        "amount_minor",
        "currency",
        "body",
        "reason",
        "created_at",
    ]
    assert events == ["seq", "intent_id", "at", "status", "state", "reason_code", "cause"]
    assert version == SCHEMA_VERSION == 2  # TASK-035: the binding table (test_journal_binding)


def test_the_connection_settings(tmp_path: Path) -> None:
    journal = open_journal(tmp_path)
    assert journal.settings() == {
        "synchronous": 2,  # FULL
        "foreign_keys": 1,
        "locking_mode": "exclusive",
    }
    journal.close()


# --- create and append ----------------------------------------------------------------------


def test_create_writes_the_intent_and_its_pending_send_event(tmp_path: Path) -> None:
    journal = open_journal(tmp_path)
    intent_id = _create(journal)
    intent = journal.intent(intent_id)
    assert intent.idempotency_key == KEY
    assert (intent.order_id, intent.amount_minor, intent.currency) == (ORDER_ID, 1_000, "EUR")
    assert intent.body == BODY and type(intent.body) is bytes
    assert intent.reason == REASON
    [event] = journal.events(intent_id)
    assert event.status is JournalStatus.PENDING_SEND
    assert (event.state, event.reason_code, event.cause) == (None, None, None)
    assert journal.current(intent_id) == event
    journal.close()
    with _raw(tmp_path / JOURNAL_NAME) as raw:
        assert raw.execute("SELECT typeof(body), body FROM intents").fetchone() == ("blob", BODY)


def test_create_is_committed_before_it_returns(tmp_path: Path) -> None:
    journal = open_journal(tmp_path)
    intent_id = _create(journal)
    journal.close()  # closing never commits: whatever is there was committed by create
    reopened = open_journal(tmp_path)
    assert [e.status for e in reopened.events(intent_id)] == [JournalStatus.PENDING_SEND]
    reopened.close()


def test_the_intent_and_its_event_are_one_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    journal = open_journal(tmp_path)
    monkeypatch.setattr(journal_module, "INSERT_EVENT", "INSERT INTO no_such_table VALUES (1)")
    with pytest.raises(sqlite3.OperationalError):
        _create(journal)
    monkeypatch.undo()
    assert journal.intents() == []
    journal.close()
    with _raw(tmp_path / JOURNAL_NAME) as raw:
        assert raw.execute("SELECT count(*) FROM intents").fetchone() == (0,)
        assert raw.execute("SELECT count(*) FROM intent_events").fetchone() == (0,)


def test_the_idempotency_key_is_unique(tmp_path: Path) -> None:
    journal = open_journal(tmp_path)
    _create(journal)
    with pytest.raises(sqlite3.IntegrityError):
        _create(journal, amount=2_000)
    assert len(journal.intents()) == 1
    assert len(journal.events(journal.intents()[0].intent_id)) == 1
    journal.close()


_TRANSITIONS = [
    pytest.param(
        JournalStatus.RECORDED, state, "R_CODE", None, state != "PENDING_APPROVAL", id=state
    )
    for state in (
        "SUCCEEDED",
        "FAILED",
        "DENIED",
        "REJECTED",
        "EXPIRED",
        "REVOKED",
        "PENDING_APPROVAL",
    )
] + [
    pytest.param(JournalStatus.OPERATOR_NEEDED, "UNKNOWN", "X", None, False, id="operator-needed"),
    pytest.param(JournalStatus.NOT_CONFIRMED, None, None, "TIMEOUT", False, id="not-confirmed"),
    pytest.param(JournalStatus.EXCEPTION, None, None, "RuntimeError", False, id="exception"),
    pytest.param(JournalStatus.CONFLICT, None, None, "IDEMPOTENCY_CONFLICT", True, id="conflict"),
    pytest.param(JournalStatus.REJECTED, None, None, "INVALID_ARGS", True, id="rejected"),
]


@pytest.mark.parametrize(("status", "state", "reason_code", "cause", "final"), _TRANSITIONS)
def test_every_status_transition_is_one_appended_event(
    tmp_path: Path,
    status: JournalStatus,
    state: str | None,
    reason_code: str | None,
    cause: str | None,
    final: bool,
) -> None:
    journal = open_journal(tmp_path)
    intent_id = _create(journal)
    event = journal.append(intent_id, status, state=state, reason_code=reason_code, cause=cause)
    assert [e.status for e in journal.events(intent_id)] == [JournalStatus.PENDING_SEND, status]
    assert journal.current(intent_id) == event
    assert (event.state, event.reason_code, event.cause) == (state, reason_code, cause)
    assert is_final(event.status, event.state) is final
    assert journal.is_unresolved(intent_id) is not final
    journal.close()


def test_the_current_status_is_the_last_event_by_seq(tmp_path: Path) -> None:
    journal = open_journal(tmp_path)
    intent_id = _create(journal)
    journal.append(intent_id, JournalStatus.NOT_CONFIRMED, cause="CONNECTION_ERROR")
    journal.append(intent_id, JournalStatus.EXCEPTION, cause="RuntimeError")
    journal.append(intent_id, JournalStatus.RECORDED, state="PENDING_APPROVAL", reason_code="R")
    last = journal.append(intent_id, JournalStatus.RECORDED, state="SUCCEEDED", reason_code="R")
    events = journal.events(intent_id)
    assert [e.seq for e in events] == sorted(e.seq for e in events)
    assert len({e.seq for e in events}) == 5
    assert journal.current(intent_id) == last
    assert not journal.is_unresolved(intent_id)
    journal.close()


def test_pending_send_is_only_written_by_create(tmp_path: Path) -> None:
    journal = open_journal(tmp_path)
    intent_id = _create(journal)
    with pytest.raises(ValueError):
        journal.append(intent_id, JournalStatus.PENDING_SEND)
    assert len(journal.events(intent_id)) == 1
    journal.close()


def test_an_event_for_an_unknown_intent_is_refused(tmp_path: Path) -> None:
    journal = open_journal(tmp_path)
    with pytest.raises(sqlite3.IntegrityError):
        journal.append("00000000-0000-4000-8000-000000000000", JournalStatus.CONFLICT)
    journal.close()


def test_timestamps_are_utc_iso8601_from_the_injected_clock(tmp_path: Path) -> None:
    plus_two = datetime.timezone(datetime.timedelta(hours=2))
    # One reading per write: the intent and its PENDING_SEND event share it.
    moments = iter(
        [
            datetime.datetime(2026, 12, 10, 14, 0, 0, tzinfo=plus_two),
            datetime.datetime(2026, 12, 10, 14, 0, 5, tzinfo=plus_two),
        ]
    )
    journal = Journal(tmp_path / JOURNAL_NAME, gateway_url=BASE_URL, clock=lambda: next(moments))
    intent_id = _create(journal)
    journal.append(intent_id, JournalStatus.CONFLICT)
    assert journal.intent(intent_id).created_at == "2026-12-10T12:00:00.000000+00:00"
    assert [e.at for e in journal.events(intent_id)] == [
        "2026-12-10T12:00:00.000000+00:00",
        "2026-12-10T12:00:05.000000+00:00",
    ]
    journal.close()


def test_a_naive_clock_is_refused(tmp_path: Path) -> None:
    journal = Journal(
        tmp_path / JOURNAL_NAME,
        gateway_url=BASE_URL,
        clock=lambda: datetime.datetime(2026, 12, 10),
    )
    with pytest.raises(ValueError):
        _create(journal)
    assert journal.intents() == []
    journal.close()


# --- append-only ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE intents SET amount_minor = 1",
        "UPDATE intents SET body = x'00'",
        "UPDATE intents SET idempotency_key = 'other'",
        "DELETE FROM intents",
        "UPDATE intent_events SET status = 'CONFLICT'",
        "UPDATE intent_events SET cause = NULL",
        "DELETE FROM intent_events",
        "DELETE FROM intent_events WHERE seq = (SELECT max(seq) FROM intent_events)",
    ],
)
def test_update_and_delete_raise_on_both_tables(tmp_path: Path, statement: str) -> None:
    journal = open_journal(tmp_path)
    intent_id = _create(journal)
    journal.append(intent_id, JournalStatus.NOT_CONFIRMED, cause="TIMEOUT")
    journal.close()
    with _raw(tmp_path / JOURNAL_NAME) as raw:
        raw.execute("PRAGMA foreign_keys=ON")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            raw.execute(statement)
        assert raw.execute("SELECT count(*) FROM intents").fetchone() == (1,)
        assert raw.execute("SELECT count(*) FROM intent_events").fetchone() == (2,)
        assert raw.execute("SELECT amount_minor, body FROM intents").fetchone() == (1_000, BODY)


@pytest.mark.parametrize("status", ["DONE", "pending_send", ""])
def test_an_unknown_status_is_refused_by_the_schema(tmp_path: Path, status: str) -> None:
    journal = open_journal(tmp_path)
    intent_id = _create(journal)
    journal.close()
    with _raw(tmp_path / JOURNAL_NAME) as raw, pytest.raises(sqlite3.IntegrityError):
        raw.execute(
            "INSERT INTO intent_events (intent_id, at, status) VALUES (?, 'x', ?)",
            (intent_id, status),
        )


# --- the lock and the version ---------------------------------------------------------------


def test_a_second_open_on_the_same_file_fails_fast(tmp_path: Path) -> None:
    first = open_journal(tmp_path)
    started = time.monotonic()
    with pytest.raises(JournalLockedError) as caught:
        open_journal(tmp_path)
    assert time.monotonic() - started < 1.0
    assert str(caught.value) == "journal is in use by another process"
    first.close()
    open_journal(tmp_path).close()  # free again once the first one is closed


def test_a_second_open_fails_even_when_the_first_only_read(tmp_path: Path) -> None:
    open_journal(tmp_path).close()  # the file exists; the next open writes nothing
    first = open_journal(tmp_path)
    with pytest.raises(JournalLockedError):
        open_journal(tmp_path)
    first.close()


def test_an_unknown_schema_version_refuses_to_open(tmp_path: Path) -> None:
    open_journal(tmp_path).close()
    with _raw(tmp_path / JOURNAL_NAME) as raw:
        raw.execute("PRAGMA user_version = 3")
    with pytest.raises(JournalVersionError) as caught:
        open_journal(tmp_path)
    assert str(caught.value) == "journal schema version is not supported"
    with _raw(tmp_path / JOURNAL_NAME) as raw:  # refused, and the lock was released
        assert raw.execute("PRAGMA user_version").fetchone() == (3,)


def test_a_foreign_sqlite_file_refuses_to_open(tmp_path: Path) -> None:
    with _raw(tmp_path / JOURNAL_NAME) as raw:
        raw.execute("CREATE TABLE something (x)")
    with pytest.raises(JournalVersionError):
        open_journal(tmp_path)


# --- finality and the guard queries ---------------------------------------------------------


def test_final_gateway_states_are_the_adr_list() -> None:
    assert {"SUCCEEDED", "FAILED", "DENIED", "REJECTED", "EXPIRED", "REVOKED"} == set(
        FINAL_GATEWAY_STATES
    )


def test_every_state_the_client_can_record_is_classified() -> None:
    # A `Recorded` state outside FINAL + PENDING_APPROVAL would need a Tech Lead decision.
    recorded = ANSWER_STATES - OPERATOR_STATES
    assert recorded == set(FINAL_GATEWAY_STATES) | {"PENDING_APPROVAL"}


@pytest.mark.parametrize(
    ("status", "state", "final"),
    [
        (JournalStatus.PENDING_SEND, None, False),
        (JournalStatus.RECORDED, "PENDING_APPROVAL", False),
        (JournalStatus.RECORDED, "SUCCEEDED", True),
        (JournalStatus.RECORDED, None, False),  # never written; fail safe: resumed
        (JournalStatus.RECORDED, "AUTHORIZED", False),
        (JournalStatus.OPERATOR_NEEDED, "UNKNOWN", False),
        (JournalStatus.NOT_CONFIRMED, None, False),
        (JournalStatus.EXCEPTION, None, False),
        (JournalStatus.CONFLICT, None, True),
        (JournalStatus.REJECTED, None, True),
    ],
)
def test_finality_per_status(status: JournalStatus, state: str | None, final: bool) -> None:
    assert is_final(status, state) is final


def test_unresolved_is_oldest_first_and_skips_final_intents(tmp_path: Path) -> None:
    journal = Journal(tmp_path / JOURNAL_NAME, gateway_url=BASE_URL, clock=Clock())
    ids = [_create(journal, key=f"intent-{n:032x}", amount=1_000 + n) for n in range(4)]
    journal.append(ids[1], JournalStatus.RECORDED, state="SUCCEEDED")
    journal.append(ids[2], JournalStatus.RECORDED, state="PENDING_APPROVAL")
    assert [i.intent_id for i in journal.unresolved()] == [ids[0], ids[2], ids[3]]
    assert journal.has_unresolved(ORDER_ID, 1_000, "EUR")
    assert not journal.has_unresolved(ORDER_ID, 1_001, "EUR")  # final
    assert journal.has_unresolved(ORDER_ID, 1_002, "EUR")  # awaiting review
    assert not journal.has_unresolved(ORDER_ID, 1_000, "USD")
    assert not journal.has_unresolved("22222222-2222-4222-8222-222222222222", 1_000, "EUR")
    journal.close()
