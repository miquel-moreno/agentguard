"""The account CLI end to end (`main`), against an engine that answers its statements
(TASK-041; ADR-004 §6, DR-02, DR-12).

What PostgreSQL does (the triggers, the grants, the concurrency, the retention) is covered by
the owner-run tests/integration/test_console_accounts.py. Here: the order of the statements,
the parameters, the fixed lines, the exit codes, and a marker sweep: the temporary password
is printed once, on stdout, and never reaches a log record, stderr or the audit row; nor does
the login name.
"""

import json
import re
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import psycopg
import pytest
from sqlalchemy.exc import OperationalError

from agentguard.cli import accounts as cli
from agentguard.config import Settings
from agentguard.console.passwords import Passwords
from agentguard.domain.accounts import account_throttle_key, valid_login_name
from agentguard.domain.audit import ActorType, validate_payload_values
from agentguard.persistence.accounts import create_account, disable_account
from tests.support import RecordCapture, capture_all_logs

TENANT = uuid.UUID("00000000-0000-4000-8000-0000000000a1")
REVIEWER = uuid.UUID("00000000-0000-4000-8000-0000000000a2")
ACCOUNT = uuid.UUID("00000000-0000-4000-8000-0000000000a3")
LOGIN = "agsentinel.login"  # the marker of the sweep
OPERATOR = "olivia"
TARGET = ["--tenant", "acme", "--login", LOGIN, "--operator", OPERATOR]
CREATE = ["create", *TARGET, "--reviewer", "reviewer-alice"]
DISABLE = ["disable", *TARGET]
RESET = ["reset", *TARGET]


class _Result:
    def __init__(self, row: Any = None, scalar: Any = None, rowcount: int = 0) -> None:
        self.row, self.scalar, self.rowcount = row, scalar, rowcount

    def one_or_none(self) -> Any:
        return self.row

    def first(self) -> Any:
        return self.row

    def scalar_one_or_none(self) -> Any:
        return self.scalar

    def scalar_one(self) -> Any:
        return self.scalar


class FakeDatabase:
    """One connection that is also its engine. `committed` is set by a clean exit only."""

    def __init__(self, **answers: Any) -> None:
        self.answers: dict[str, Any] = {
            "reviewer": SimpleNamespace(tenant_id=TENANT, reviewer_id=REVIEWER),
            "inserted": ACCOUNT,
            "has_account": None,
            "tenant": TENANT,
            "account": SimpleNamespace(id=ACCOUNT, reviewer_id=REVIEWER, status="active"),
            "fail_on": None,
            "error": None,
        } | answers
        self.calls: list[tuple[str, Mapping[str, Any]]] = []
        self.committed = False

    @contextmanager
    def begin(self) -> Iterator["FakeDatabase"]:
        yield self
        self.committed = True

    def dispose(self) -> None:
        return None

    def execute(self, statement: object, params: Mapping[str, Any] | None = None) -> _Result:
        sql = str(statement)
        self.calls.append((sql, dict(params or {})))
        fail_on = self.answers["fail_on"]
        if fail_on is not None and sql.startswith(fail_on):
            raise self.answers["error"]
        if sql.startswith("SELECT t.id AS tenant_id"):
            return _Result(row=self.answers["reviewer"])
        if sql.startswith("INSERT INTO console.accounts"):
            return _Result(scalar=self.answers["inserted"])
        if sql.startswith("SELECT 1 FROM console.accounts"):
            return _Result(row=self.answers["has_account"])
        if sql.startswith("SELECT id FROM tenants"):
            return _Result(scalar=self.answers["tenant"])
        if "FOR UPDATE" in sql:
            return _Result(row=self.answers["account"])
        if sql.startswith("SELECT count(*)"):
            return _Result(scalar=3 if "console.sessions" in sql else 4)
        if sql.startswith("DELETE FROM console.sessions"):
            return _Result(rowcount=3)
        if sql.startswith("DELETE FROM console.sign_in_throttle"):
            return _Result(rowcount=4)
        return _Result()

    def params(self, start: str) -> Mapping[str, Any]:
        [found] = [params for sql, params in self.calls if sql.startswith(start)]
        return found

    @property
    def steps(self) -> list[str]:
        """The first words of each statement."""
        return [" ".join(sql.split()[:3]) for sql, _ in self.calls]


class Outcome(SimpleNamespace):
    code: int
    out: str
    err: str
    logs: RecordCapture


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("AGENTGUARD_ENV", "AGENTGUARD_TEST_HOOKS", "AGENTGUARD_DEBUG"):
        monkeypatch.delenv(name, raising=False)


def _run(argv: list[str], database: FakeDatabase, capsys: pytest.CaptureFixture[str]) -> Outcome:
    with capture_all_logs() as logs:
        code = cli.main(argv, engine=database)  # type: ignore[arg-type]
    captured = capsys.readouterr()
    return Outcome(code=code, out=captured.out, err=captured.err, logs=logs)


def _audit_row(database: FakeDatabase) -> Mapping[str, Any]:
    return database.params("INSERT INTO audit_events")


# --- the three commands -------------------------------------------------------------------


def test_create(capsys: pytest.CaptureFixture[str]) -> None:
    database = FakeDatabase()
    outcome = _run(CREATE, database, capsys)
    assert outcome.code == 0
    assert database.committed
    assert database.steps == [
        "SET LOCAL ROLE",
        "SET LOCAL lock_timeout",
        "SELECT t.id AS",
        "INSERT INTO console.accounts",
        "INSERT INTO audit_events",
    ]
    assert database.calls[0][0] == "SET LOCAL ROLE agentguard_console_admin"
    sql, inserted = database.calls[3]
    assert "'active', true, clock_timestamp() + make_interval(hours => :lifetime_hours)" in sql
    assert inserted["lifetime_hours"] == 24
    assert (inserted["tenant_id"], inserted["reviewer_id"]) == (TENANT, REVIEWER)
    assert inserted["login_name"] == LOGIN
    # The stored hash is the printed password's.
    assert Passwords().verify(inserted["password_hash"], outcome.out.strip()) is True
    assert outcome.err.splitlines() == [
        cli.CREATED_MESSAGE,
        cli.SHOWN_ONCE_HINT,
        cli.API_KEY_HINT,
    ]


def test_reset(capsys: pytest.CaptureFixture[str]) -> None:
    for status in ("active", "disabled"):  # the only way to re-enable an account
        account = SimpleNamespace(id=ACCOUNT, reviewer_id=REVIEWER, status=status)
        database = FakeDatabase(account=account)
        outcome = _run(RESET, database, capsys)
        assert outcome.code == 0 and database.committed
        # Account row first, then its sessions (lock order, DR-02).
        assert database.steps == [
            "SET LOCAL ROLE",
            "SET LOCAL lock_timeout",
            "SELECT id FROM",
            "SELECT id, reviewer_id,",
            "UPDATE console.accounts SET",
            "UPDATE console.sessions SET",
            "DELETE FROM console.sign_in_throttle",
            "INSERT INTO audit_events",
        ]
        assert "FOR UPDATE" in database.calls[3][0]
        update = database.calls[4][0]
        for change in (
            "must_change_password = true",
            "status = 'active'",
            "credential_generation = credential_generation + 1",
            "initial_password_expires_at = clock_timestamp() + make_interval",
        ):
            assert change in update, change
        stored = database.calls[4][1]["password_hash"]
        assert Passwords().verify(stored, outcome.out.strip()) is True
        assert database.calls[5][1] == {"account_id": ACCOUNT, "reason": "ACCOUNT_RESET"}
        assert database.calls[6][1] == {
            "kind": "account",
            "key_hash": account_throttle_key(LOGIN),
        }
        assert outcome.err.splitlines()[0] == cli.RESET_MESSAGE
        assert cli.API_KEY_HINT in outcome.err


def test_disable(capsys: pytest.CaptureFixture[str]) -> None:
    database = FakeDatabase()
    outcome = _run(DISABLE, database, capsys)
    assert outcome.code == 0 and database.committed
    assert database.steps[2:] == [
        "SELECT id FROM",
        "SELECT id, reviewer_id,",
        "UPDATE console.accounts SET",
        "UPDATE console.sessions SET",
        "INSERT INTO audit_events",
    ]
    update = database.calls[4][0]
    assert "status = 'disabled'" in update
    assert "credential_generation = credential_generation + 1" in update
    assert database.calls[5][1] == {"account_id": ACCOUNT, "reason": "ACCOUNT_DISABLED"}
    assert outcome.out == ""
    assert outcome.err.splitlines() == [cli.DISABLED_MESSAGE, cli.API_KEY_HINT]


def test_disabling_a_disabled_account_changes_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    account = SimpleNamespace(id=ACCOUNT, reviewer_id=REVIEWER, status="disabled")
    database = FakeDatabase(account=account)
    outcome = _run(DISABLE, database, capsys)
    assert outcome.code == 0
    assert database.steps[2:] == ["SELECT id FROM", "SELECT id, reviewer_id,"]  # no write
    assert outcome.err.splitlines() == [cli.ALREADY_DISABLED_MESSAGE, cli.API_KEY_HINT]


@pytest.mark.parametrize(
    ("argv", "event"),
    [
        (CREATE, "console_account.created"),
        (DISABLE, "console_account.disabled"),
        (RESET, "console_account.reset"),
    ],
)
def test_one_audit_event_with_ids_only(
    argv: list[str], event: str, capsys: pytest.CaptureFixture[str]
) -> None:
    database = FakeDatabase()
    _run(argv, database, capsys)
    row = _audit_row(database)  # exactly one
    payload = json.loads(row["payload"])
    assert payload == {"account_id": str(ACCOUNT), "reviewer_id": str(REVIEWER)}
    assert validate_payload_values(event, payload) == ()
    assert {name: row[name] for name in ("tenant_id", "actor_type", "actor_id", "event_type")} == {
        "tenant_id": TENANT,
        "actor_type": ActorType.OPERATOR_CLI.value,
        "actor_id": OPERATOR,
        "event_type": event,
    }
    assert LOGIN not in repr(row)


# --- refusals -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "answers", "message"),
    [
        (CREATE, {"reviewer": None}, "error: no such tenant or active reviewer"),
        (
            CREATE,
            {"inserted": None, "has_account": object()},
            "error: this reviewer already has an account",
        ),
        (CREATE, {"inserted": None}, "error: this login name is already in use"),
        (RESET, {"tenant": None}, "error: no such tenant or account"),
        (RESET, {"account": None}, "error: no such tenant or account"),
        (DISABLE, {"tenant": None}, "error: no such tenant or account"),
        (DISABLE, {"account": None}, "error: no such tenant or account"),
    ],
)
def test_a_refusal_is_exit_2_with_a_fixed_line_and_no_write(
    argv: list[str],
    answers: dict[str, Any],
    message: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = FakeDatabase(**answers)
    outcome = _run(argv, database, capsys)
    assert (outcome.code, outcome.out, outcome.err) == (2, "", message + "\n")
    assert not any(step.startswith(("UPDATE", "DELETE")) for step in database.steps)
    assert "INSERT INTO audit_events" not in database.steps


BAD_LOGINS = [
    "",
    "ab",
    "a" * 65,
    "Alice.console",
    ".alice",
    "-alice",
    "alice console",
    "alice@example",
    "alicé.console",
    "alice\n",
]


@pytest.mark.parametrize("login", BAD_LOGINS)
def test_a_bad_login_name_is_refused(login: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert not valid_login_name(login)
    argv = [login if value == LOGIN else value for value in RESET]
    with pytest.raises(SystemExit) as raised:
        cli.main(argv, engine=FakeDatabase())  # type: ignore[arg-type]
    captured = capsys.readouterr()
    assert raised.value.code == 2
    assert (captured.out, captured.err) == ("", cli.INVALID_ARGUMENTS_MESSAGE + "\n")
    with pytest.raises(ValueError, match="not a login name"):
        account_throttle_key(login)  # it may be a password typed in the wrong field


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["drop"],
        CREATE[:-2],  # no reviewer
        RESET[:-2],  # no operator
        [*RESET, "--reviewer", "reviewer-alice"],
        [*RESET, "--password", "AGSENTINEL"],
        ["purge", "--tenant", "acme"],
        ["create", "--reviewer", "AGSENTINEL name", *TARGET],
        ["reset", "--tenant", "AGSENTINEL", "--login", LOGIN, "--operator", OPERATOR],
        ["reset", "--tenant", "acme", "--login", LOGIN, "--operator", "AGSENTINEL Smith"],
    ],
)
def test_bad_arguments_are_one_fixed_line(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        cli.main(argv, engine=FakeDatabase())  # type: ignore[arg-type]
    captured = capsys.readouterr()
    assert raised.value.code == 2
    assert (captured.out, captured.err) == ("", cli.INVALID_ARGUMENTS_MESSAGE + "\n")


def test_bad_settings_are_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AGENTGUARD_ENV", "AGSENTINEL")
    outcome = _run(RESET, FakeDatabase(), capsys)
    assert (outcome.code, outcome.out) == (2, "")
    assert outcome.err == cli.INVALID_SETTINGS_MESSAGE + "\n"


def test_the_transactions_check_their_input_themselves() -> None:
    database: Any = FakeDatabase()
    with pytest.raises(ValueError, match="invalid login name"):
        create_account(
            database,
            tenant_slug="acme",
            reviewer_name="reviewer-alice",
            login_name="Not A Login",
            password_hash=Passwords().hash("any long enough value"),
            operator=OPERATOR,
        )
    with pytest.raises(ValueError, match="invalid operator name"):
        disable_account(database, tenant_slug="acme", login_name=LOGIN, operator="Olivia S.")
    assert database.calls == []


# --- database errors ----------------------------------------------------------------------


def _error(kind: type[psycopg.Error]) -> OperationalError:
    return OperationalError("AGSENTINEL statement", {"p": LOGIN}, kind("AGSENTINEL"))


@pytest.mark.parametrize(
    ("kind", "message"),
    [
        (psycopg.errors.LockNotAvailable, cli.LOCKED_MESSAGE),
        (psycopg.errors.AdminShutdown, cli.DATABASE_ERROR_MESSAGE),
    ],
)
@pytest.mark.parametrize("argv", [CREATE, DISABLE, RESET], ids=["create", "disable", "reset"])
def test_a_database_error_is_exit_1_and_prints_no_password(
    argv: list[str], kind: type[psycopg.Error], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    database = FakeDatabase(fail_on="INSERT INTO audit_events", error=_error(kind))
    outcome = _run(argv, database, capsys)
    assert (outcome.code, outcome.out, outcome.err) == (1, "", message + "\n")
    assert not database.committed
    assert outcome.logs.containing("AGSENTINEL", LOGIN) == []


def test_an_engine_that_cannot_be_built_is_exit_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(_settings: Settings) -> None:
        raise _error(psycopg.errors.AdminShutdown)

    monkeypatch.setattr(cli, "build_admin_engine", refuse)
    assert cli.main(RESET) == 1
    assert capsys.readouterr().err == cli.DATABASE_ERROR_MESSAGE + "\n"


# --- the marker sweep ---------------------------------------------------------------------


@pytest.mark.parametrize("argv", [CREATE, RESET], ids=["create", "reset"])
def test_the_password_is_printed_once_and_is_nowhere_else(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    database = FakeDatabase()
    outcome = _run(argv, database, capsys)
    [password] = outcome.out.splitlines()
    assert re.fullmatch(r"[A-Za-z0-9_-]{24}", password)
    [stored] = [p["password_hash"] for _, p in database.calls if "password_hash" in p]
    assert password not in outcome.err and stored not in outcome.err
    assert LOGIN not in outcome.err
    # No log record at any level of any logger, SQLAlchemy's included.
    assert outcome.logs.containing(password, stored, LOGIN, "argon2id") == []
    # The plaintext never reaches the database layer, in a statement or a parameter.
    assert password not in repr(database.calls)


# --- the purge ----------------------------------------------------------------------------


@pytest.mark.parametrize("dry_run", [False, True])
def test_purge(dry_run: bool, capsys: pytest.CaptureFixture[str]) -> None:
    database = FakeDatabase()
    outcome = _run(["purge", "--dry-run"] if dry_run else ["purge"], database, capsys)
    assert (outcome.code, outcome.err) == (0, "")
    assert json.loads(outcome.out) == {"sessions": 3, "throttle": 4, "dry_run": dry_run}
    assert database.calls[0][0] == "SET LOCAL ROLE agentguard_console_purge"
    assert any(step.startswith("DELETE") for step in database.steps) is not dry_run
    assert "audit_events" not in repr(database.calls)
    [sessions, throttle] = database.calls[2:]
    assert sessions[1] == {"days": 7}
    assert throttle[1] == {"hours": 24, "hard_stop": 100}


def test_the_dry_run_counts_exactly_what_the_purge_deletes() -> None:
    from agentguard.persistence import accounts as module

    for count, delete in (
        (module._COUNT_SESSIONS, module._DELETE_SESSIONS),
        (module._COUNT_THROTTLE, module._DELETE_THROTTLE),
    ):
        assert str(count).removeprefix("SELECT count(*) ") == str(delete).removeprefix("DELETE ")
