"""The console's data layer (TASK-041): the login it builds, and the readiness check."""

import asyncio
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy.exc import OperationalError

from agentguard import db
from agentguard.config import ConfigurationError, Settings
from agentguard.console import store
from agentguard.console.store import (
    AccountRow,
    ChangeOutcome,
    ConsoleStore,
    Failure,
    Lifetime,
    Lookup,
    PasswordChange,
    PasswordCheck,
    SignIn,
    StoreUnavailableError,
    ThrottleKeys,
    console_store,
)
from agentguard.domain.accounts import SessionKind, SignInReason
from tests.support import capture_all_logs
from tests.unit.console.support import database_url, settings

SENTINEL = "AGSENTINEL"


class FakeEngine:
    def __init__(self, error: Exception | None = None, hold: threading.Event | None = None) -> None:
        self.error, self.hold = error, hold
        self.statements: list[str] = []

    @contextmanager
    def connect(self) -> Iterator["FakeEngine"]:
        if self.hold is not None:
            self.hold.wait(10)
        if self.error is not None:
            raise self.error
        yield self

    def execute(self, statement: object) -> None:
        self.statements.append(str(statement))


def _reachable(engine: Any, timeout: float = 2.0) -> bool:
    return asyncio.run(ConsoleStore(engine, timeout).reachable())


def test_the_check_is_one_select() -> None:
    engine = FakeEngine()
    assert _reachable(engine) is True
    assert engine.statements == ["SELECT 1"]


def test_a_database_error_is_not_ready_and_logs_its_type_only() -> None:
    error = OperationalError(f"{SENTINEL} statement", None, Exception(SENTINEL))
    with capture_all_logs() as logs:
        assert _reachable(FakeEngine(error)) is False
    assert logs.containing(SENTINEL) == []
    assert len(logs.containing("readiness check failed: database: OperationalError")) == 1


def test_a_slow_database_is_not_ready() -> None:
    release = threading.Event()

    async def check() -> bool:
        try:
            return await ConsoleStore(FakeEngine(hold=release), 0.05).reachable()  # type: ignore[arg-type]
        finally:
            release.set()  # the thread cannot be stopped; let it end

    with capture_all_logs() as logs:
        assert asyncio.run(check()) is False
    assert len(logs.containing("readiness check failed: database: TimeoutError")) == 1


def test_the_time_limit_is_2_seconds() -> None:
    assert console_store(settings())._timeout == 2.0


def test_the_running_console_connects_as_its_own_login() -> None:
    engine = console_store(settings())._probe._engine
    assert engine.url.username == "console_app"
    # The other two URLs are never read, whatever they say.
    given = settings(database_url="not a url", admin_database_url="not a url")
    assert console_store(given)._probe._engine.url.username == "console_app"


# --- the transactions (TASK-042) ----------------------------------------------------------
# What PostgreSQL makes of them is in tests/integration/test_console_sessions.py. Here: every
# statement gets exactly its parameters, the locks come first, and a refusal writes nothing.


class _Result:
    def __init__(self, row: Any) -> None:
        self.row = row

    def one(self) -> Any:
        assert self.row is not None
        return self.row

    def one_or_none(self) -> Any:
        return self.row

    def scalar_one(self) -> Any:
        return self.one()

    def scalar_one_or_none(self) -> Any:
        return self.row


class ScriptedEngine:
    """Answers each statement by its first matching text and records the statements."""

    def __init__(self, answers: dict[str, Any], error: Exception | None = None) -> None:
        self.answers, self.error = answers, error
        self.statements: list[str] = []
        self.values: list[dict[str, Any]] = []

    @contextmanager
    def begin(self) -> Iterator["ScriptedEngine"]:
        yield self

    connect = begin

    def execute(self, statement: Any, parameters: dict[str, Any] | None = None) -> _Result:
        if self.error is not None:
            raise self.error
        assert set(statement.compile().params) == set(parameters or {}), str(statement)
        self.statements.append(str(statement))
        self.values.append(parameters or {})
        for start, answer in self.answers.items():
            if start in str(statement):
                return _Result(answer)
        return _Result(None)

    def writes(self) -> list[str]:
        return [s for s in self.statements if s.startswith(("INSERT", "UPDATE", "DELETE"))]


NOW = datetime(2026, 12, 13, 9, 0, tzinfo=UTC)
CORRELATION = uuid.uuid4()
LIFETIME = Lifetime(1800, 28800)
ACCOUNT = AccountRow(uuid.uuid4(), uuid.uuid4(), "stored hash", 3, True)
SIGN_IN = SignIn(ACCOUNT, "a" * 64, "b" * 64, "c" * 64, ["d" * 64])
CHANGE = PasswordChange(ACCOUNT.account_id, "e" * 64, uuid.uuid4(), 3, "new hash", "c" * 64)
SIGN_IN_STATE = {
    "password_hash": "stored hash",
    "status": "active",
    "generation": 3,
    "must_change_password": False,
    "temporary_expired": False,
    "failures": 0,
    "account_waits": False,
    "source_waits": False,
}


def _store(answers: dict[str, Any]) -> tuple[ConsoleStore, ScriptedEngine]:
    engine = ScriptedEngine(answers)
    return ConsoleStore(engine), engine  # type: ignore[arg-type]


def test_a_sign_in_locks_the_account_then_reads_then_writes() -> None:
    store, engine = _store({"SELECT a.password_hash, a.status": SimpleNamespace(**SIGN_IN_STATE)})
    kind = asyncio.run(store.sign_in(SIGN_IN, LIFETIME, CORRELATION))
    assert kind is SessionKind.FULL
    starts = [" ".join(s.split()[:3]) for s in engine.statements]
    assert starts == [
        "SELECT id FROM",  # … FOR UPDATE
        "SELECT a.password_hash, a.status,",
        "UPDATE console.sign_in_throttle SET",
        "UPDATE console.sessions SET",
        "INSERT INTO console.sessions",
        "INSERT INTO console.security_events",
    ]
    assert engine.statements[0].endswith("FOR UPDATE")
    assert engine.values[4]["kind"] == "full" and engine.values[4]["generation"] == 3


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"generation": 4}, SignInReason.CREDENTIALS_CHANGED),
        ({"password_hash": "another hash"}, SignInReason.CREDENTIALS_CHANGED),
        ({"status": "disabled"}, SignInReason.ACCOUNT_DISABLED),
        ({"account_waits": True}, SignInReason.ACCOUNT_WAIT),
        ({"source_waits": True}, SignInReason.SOURCE_WAIT),
        ({"failures": 100}, SignInReason.HARD_STOPPED),
        ({"temporary_expired": True}, SignInReason.TEMPORARY_EXPIRED),
    ],
)
def test_a_sign_in_that_is_refused_under_the_lock_writes_nothing(
    changes: dict[str, object], expected: SignInReason
) -> None:
    state = SimpleNamespace(**{**SIGN_IN_STATE, **changes})
    store, engine = _store({"SELECT a.password_hash, a.status": state})
    assert asyncio.run(store.sign_in(SIGN_IN, LIFETIME, CORRELATION)) is expected
    assert engine.writes() == []


CHANGE_STATE = {
    "tenant_id": uuid.uuid4(),
    "status": "active",
    "generation": 3,
    "failures": 99,
    "account_waits": False,
}


def test_a_password_change_locks_the_account_then_the_session() -> None:
    state = SimpleNamespace(**CHANGE_STATE, session_live=True)
    answers = {"SELECT a.tenant_id": state, "UPDATE console.accounts": 4}
    store, engine = _store(answers)
    outcome = asyncio.run(store.change_password(CHANGE, LIFETIME, CORRELATION))
    assert outcome is ChangeOutcome.CHANGED
    locks = [s for s in engine.statements if s.endswith("FOR UPDATE")]
    assert engine.statements[:2] == locks
    assert "console.accounts" in locks[0] and "console.sessions" in locks[1]
    assert engine.writes()[0].startswith("UPDATE console.sign_in_throttle")  # zero again
    [session] = [v for v in engine.values if "idle" in v]
    assert (session["generation"], session["kind"]) == (4, "full")  # the new generation


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"generation": 4}, ChangeOutcome.SESSION_ENDED),
        ({"status": "disabled"}, ChangeOutcome.SESSION_ENDED),
        ({"session_live": False}, ChangeOutcome.SESSION_ENDED),
        (None, ChangeOutcome.SESSION_ENDED),
        ({"account_waits": True}, ChangeOutcome.BLOCKED),
        ({"failures": 100}, ChangeOutcome.BLOCKED),
        # The end of the session says nothing about the counter.
        ({"session_live": False, "failures": 100}, ChangeOutcome.SESSION_ENDED),
    ],
)
def test_a_refused_password_change_writes_nothing(
    changes: dict[str, object] | None, expected: ChangeOutcome
) -> None:
    good = {**CHANGE_STATE, "session_live": True}
    state = None if changes is None else SimpleNamespace(**{**good, **changes})
    store, engine = _store({"SELECT a.tenant_id": state})
    assert asyncio.run(store.change_password(CHANGE, LIFETIME, CORRELATION)) is expected
    assert engine.writes() == []


@pytest.mark.parametrize(
    ("waits", "failures", "blocked"),
    [
        (False, 0, None),
        (False, 99, None),
        (True, 12, SignInReason.ACCOUNT_WAIT),
        (False, 100, SignInReason.HARD_STOPPED),
    ],
)
def test_the_password_check_says_whether_the_account_is_blocked(
    waits: bool, failures: int, blocked: SignInReason | None
) -> None:
    stored = uuid.uuid4().hex
    row = SimpleNamespace(password_hash=stored, failures=failures, account_waits=waits)
    store, engine = _store({"SELECT a.password_hash, coalesce": row})
    found = asyncio.run(store.password_check(ACCOUNT.account_id, "e" * 64))
    assert found == PasswordCheck(stored, blocked)
    assert "source" not in engine.statements[0]  # the person has signed in
    assert stored not in repr(found)


@pytest.mark.parametrize("counted", [True, False])
def test_a_wrong_current_password_moves_the_accounts_counter_only(counted: bool) -> None:
    store, engine = _store({"VALUES ('account'": 1} if counted else {})
    given = (ACCOUNT.account_id, "e" * 64, CORRELATION)
    assert asyncio.run(store.record_wrong_password(*given)) is counted
    counter, event = engine.statements
    assert "'account'" in counter and "ON CONFLICT" in counter and "'source'" not in counter
    assert (engine.values[0]["key"], engine.values[0]["cap"]) == ("e" * 64, 100)
    assert event.startswith("INSERT INTO console.security_events")
    assert engine.values[1]["event_type"] == "password.refused"
    assert engine.values[1]["reason_code"] == ("WRONG_PASSWORD" if counted else "ACCOUNT_WAIT")


def test_the_idle_extension_is_judged_after_the_lock() -> None:
    store, engine = _store({"UPDATE console.sessions AS s SET idle": NOW})
    assert asyncio.run(store.extend(uuid.uuid4(), 1800)) == NOW
    lock, extension = engine.statements
    assert lock.endswith("FOR UPDATE")
    # `now()` is the start of the transaction: before the wait.
    assert "clock_timestamp()" in extension and " now()" not in extension


@pytest.mark.parametrize("failure_is_verified", [True, False])
@pytest.mark.parametrize("blocked", [None, "source", "account"])
def test_a_failure_is_one_statement_per_counter(
    blocked: str | None, failure_is_verified: bool
) -> None:
    answers = {
        kind: 1 for kind in ("VALUES ('source'", "VALUES ('account'") if str(blocked) not in kind
    }
    store, engine = _store(answers)
    reason = SignInReason.WRONG_PASSWORD
    failure = Failure(reason, "b" * 64, "a" * 64, failure_is_verified, ACCOUNT.account_id, None)
    assert asyncio.run(store.record_failure(failure, CORRELATION)) == (blocked is None)
    counters = [s for s in engine.statements if "sign_in_throttle" in s]
    assert len(counters) == (1 if blocked == "source" else 2)
    assert all("ON CONFLICT" in s and "RETURNING" in s for s in counters)
    event = engine.values[-1]
    assert (event["event_type"], event["reason_code"]) == {
        None: ("sign_in.failed", "WRONG_PASSWORD"),
        "source": ("sign_in.throttled", "SOURCE_WAIT"),
        "account": ("sign_in.throttled", "ACCOUNT_WAIT"),
    }[blocked]
    if blocked != "source":
        assert engine.values[1]["cap"] == (100 if failure_is_verified else 99)
    assert engine.values[0]["cap"] == 99


def test_every_other_statement_gets_its_parameters() -> None:
    look_up = SimpleNamespace(account_id=None, failures=100, account_waits=False, source_waits=True)
    store, engine = _store({"FROM (SELECT 1 AS one)": look_up})

    async def all_of_them() -> None:
        assert await store.session("a" * 64) is None
        await store.sign_out(uuid.uuid4(), CORRELATION)
        found = await store.look_up("alice.console", ThrottleKeys("a" * 64, "b" * 64, "c" * 64))
        assert found == Lookup(None, "b" * 64, True, SignInReason.SOURCE_WAIT)
        await store.record_waiting(found, SignInReason.SOURCE_WAIT, CORRELATION)
        await store.replace_hash(ACCOUNT.account_id, "stored hash", "new hash")
        assert await store.password_check(ACCOUNT.account_id, "a" * 64) is None
        await store.record_password_blocked(
            ACCOUNT.account_id, SignInReason.HARD_STOPPED, CORRELATION
        )

    asyncio.run(all_of_them())
    assert len(engine.statements) == 7
    assert engine.values[-1]["reason_code"] == "HARD_STOPPED"


def test_a_database_error_in_a_transaction_is_one_fixed_line() -> None:
    error = OperationalError(f"{SENTINEL} statement", {"x": SENTINEL}, Exception(SENTINEL))
    store = ConsoleStore(ScriptedEngine({}, error))  # type: ignore[arg-type]
    with capture_all_logs() as logs, pytest.raises(StoreUnavailableError) as raised:
        asyncio.run(store.session("a" * 64))
    assert str(raised.value) == "the console's database is not available"
    assert raised.value.__cause__ is None
    assert logs.containing(SENTINEL) == []
    assert len(logs.containing("console database error: OperationalError")) == 1


def test_no_hash_key_or_login_in_a_repr() -> None:
    shown = repr((ACCOUNT, SIGN_IN, CHANGE, ThrottleKeys("a" * 64, "b" * 64, "c" * 64)))
    for secret in ("stored hash", "new hash", *(letter * 64 for letter in "abcde")):
        assert secret not in shown


# --- the login ----------------------------------------------------------------------------


@pytest.mark.parametrize("login", ["agentguard", "gateway_app", "executor_app"])
def test_the_engine_of_any_other_login_is_refused(login: str) -> None:
    given = Settings.model_validate({"console_database_url": database_url(login)})
    with pytest.raises(ConfigurationError):
        db.build_console_engine(given)
    with pytest.raises(ConfigurationError):
        store.console_store(Settings.model_validate({"console_database_url": None}))
