"""U2 (TASK-020, external audit M07): every operator CLI drops to its least-privilege
role with `SET LOCAL ROLE` as the first statement of its transaction, and fails closed
when the database refuses the role.

audit -> agentguard_auditor, keys -> agentguard_key_admin, revoke ->
agentguard_policy_admin, reconcile -> agentguard_gateway, accounts ->
agentguard_console_admin, accounts purge -> agentguard_console_purge (TASK-041).

Each CLI runs end to end (`main`) against a recording engine that answers every
statement with an empty result, so the real code path issues its real statements. A
refusal is the error PostgreSQL raises for `SET ROLE` (42501 without membership, 22023
for a role that does not exist): the CLI exits non-zero with the fixed line
`ROLE_REFUSED_MESSAGE` and runs no further statement.
"""

import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
import pytest
from sqlalchemy.exc import OperationalError, ProgrammingError

from agentguard.cli import accounts as accounts_cli
from agentguard.cli import audit as audit_cli
from agentguard.cli import keys as keys_cli
from agentguard.cli import reconcile as reconcile_cli
from agentguard.cli import revoke as revoke_cli
from agentguard.persistence import roles

REQUEST = str(uuid.UUID("00000000-0000-4000-8000-0000000000c1"))
VERSION = str(uuid.UUID("00000000-0000-4000-8000-0000000000c2"))
MARKER = "MARKER-51f0"


class _Result:
    rowcount = 0

    def all(self) -> list[Any]:
        return []

    def one_or_none(self) -> None:
        return None

    def scalar_one_or_none(self) -> None:
        return None

    def first(self) -> None:
        return None


class _Transaction:
    def __init__(self) -> None:
        self.is_active = True

    def commit(self) -> None:
        self.is_active = False

    def rollback(self) -> None:
        self.is_active = False

    def __enter__(self) -> "_Transaction":
        return self

    def __exit__(self, *exc: object) -> None:
        self.is_active = False


class RecordingConnection:
    """Records every statement; raises `refusal` on `SET LOCAL ROLE` when given."""

    def __init__(self, refusal: Exception | None) -> None:
        self.statements: list[str] = []
        self.refusal = refusal

    def execute(self, statement: object, params: object = None) -> _Result:
        sql = str(statement)
        self.statements.append(sql)
        if self.refusal is not None and sql.startswith("SET LOCAL ROLE"):
            raise self.refusal
        return _Result()

    def begin(self) -> _Transaction:
        return _Transaction()

    def __enter__(self) -> "RecordingConnection":
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class RecordingEngine:
    def __init__(self, refusal: Exception | None = None) -> None:
        self.connection = RecordingConnection(refusal)

    def connect(self) -> RecordingConnection:
        return self.connection

    @contextmanager
    def begin(self) -> Iterator[RecordingConnection]:
        yield self.connection

    def dispose(self) -> None:
        return None

    @property
    def statements(self) -> list[str]:
        return self.connection.statements


def _refusal(error: type[psycopg.Error]) -> ProgrammingError:
    return ProgrammingError("SET LOCAL ROLE", None, error(MARKER))


def _audit(engine: Any) -> int:
    return audit_cli.main(["trace", "--tenant", "acme", "--request", REQUEST], engine=engine)


def _keys(engine: Any) -> int:
    return keys_cli.main(["issue", "--tenant", "acme", "--agent", "support-bot"], engine=engine)


def _keys_revoke(engine: Any) -> int:
    return keys_cli.main(["revoke", "--prefix", "abcdefghijkl"], engine=engine)


def _revoke(engine: Any) -> int:
    argv = ["policy", "--tenant", "acme", "--version", VERSION]
    argv += ["--reason-code", "SECURITY_INCIDENT", "--operator", "alice"]
    return revoke_cli.main(argv, engine=engine)


def _revoke_action(engine: Any) -> int:
    argv = ["action", "--tenant", "acme", "--request", REQUEST]
    argv += ["--reason-code", "CUSTOMER_REQUEST", "--operator", "alice"]
    return revoke_cli.main(argv, engine=engine)


def _reconcile(engine: Any) -> int:
    return reconcile_cli.main(["run"], engine=engine)


_ACCOUNT = ["--tenant", "acme", "--login", "alice.console", "--operator", "olivia"]


def _accounts_create(engine: Any) -> int:
    argv = ["create", *_ACCOUNT, "--reviewer", "reviewer-alice"]
    return accounts_cli.main(argv, engine=engine)


def _accounts_disable(engine: Any) -> int:
    return accounts_cli.main(["disable", *_ACCOUNT], engine=engine)


def _accounts_reset(engine: Any) -> int:
    return accounts_cli.main(["reset", *_ACCOUNT], engine=engine)


def _accounts_purge(engine: Any) -> int:
    return accounts_cli.main(["purge"], engine=engine)


CLIS: dict[str, tuple[Callable[[Any], int], str]] = {
    "accounts-create": (_accounts_create, "agentguard_console_admin"),
    "accounts-disable": (_accounts_disable, "agentguard_console_admin"),
    "accounts-reset": (_accounts_reset, "agentguard_console_admin"),
    "accounts-purge": (_accounts_purge, "agentguard_console_purge"),
    "audit-trace": (_audit, "agentguard_auditor"),
    "keys-issue": (_keys, "agentguard_key_admin"),
    "keys-revoke": (_keys_revoke, "agentguard_key_admin"),
    "revoke-policy": (_revoke, "agentguard_policy_admin"),
    "revoke-action": (_revoke_action, "agentguard_policy_admin"),
    "reconcile-run": (_reconcile, "agentguard_gateway"),
}


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("AGENTGUARD_ENV", "AGENTGUARD_TEST_HOOKS", "AGENTGUARD_DEBUG"):
        monkeypatch.delenv(name, raising=False)


def test_the_cli_to_role_mapping() -> None:
    assert dict(roles.CLI_ROLES) == {
        "audit": "agentguard_auditor",
        "keys": "agentguard_key_admin",
        "revoke": "agentguard_policy_admin",
        "reconcile": "agentguard_gateway",
        "accounts": "agentguard_console_admin",
        "accounts purge": "agentguard_console_purge",
    }
    assert roles.AUDITOR_ROLE == "agentguard_auditor"
    assert roles.KEY_ADMIN_ROLE == "agentguard_key_admin"


def test_every_set_role_statement_is_a_literal_for_its_role() -> None:
    assert {role: str(statement) for role, statement in roles.SET_ROLE.items()} == {
        role: f"SET LOCAL ROLE {role}" for role in roles.CLI_ROLES.values()
    }


@pytest.mark.parametrize("cli", sorted(CLIS))
def test_set_local_role_is_the_first_statement(
    cli: str, capsys: pytest.CaptureFixture[str]
) -> None:
    run, role = CLIS[cli]
    engine = RecordingEngine()

    run(engine)
    capsys.readouterr()

    assert engine.statements, "the CLI ran no statement"
    assert engine.statements[0] == f"SET LOCAL ROLE {role}"
    # Exactly one role change, never back to the connecting login.
    assert [s for s in engine.statements if "ROLE" in s] == [f"SET LOCAL ROLE {role}"]


def test_the_audit_trace_snapshot_follows_the_role() -> None:
    engine = RecordingEngine()
    _audit(engine)
    assert engine.statements[:2] == [
        "SET LOCAL ROLE agentguard_auditor",
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY",
    ]


@pytest.mark.parametrize(
    "error", [psycopg.errors.InsufficientPrivilege, psycopg.errors.InvalidParameterValue]
)
@pytest.mark.parametrize("cli", sorted(CLIS))
def test_a_refused_role_fails_closed_with_the_fixed_line(
    cli: str, error: type[psycopg.Error], capsys: pytest.CaptureFixture[str]
) -> None:
    run, role = CLIS[cli]
    engine = RecordingEngine(_refusal(error))

    code = run(engine)
    captured = capsys.readouterr()

    assert code != 0
    assert code == 1
    assert captured.err == roles.ROLE_REFUSED_MESSAGE + "\n"
    assert captured.out == ""
    assert MARKER not in captured.err
    assert engine.statements == [f"SET LOCAL ROLE {role}"]  # nothing after the refusal


def test_the_fixed_line_names_no_role_and_no_input() -> None:
    assert roles.ROLE_REFUSED_MESSAGE == (
        "error: the database refused the operator role; nothing was done"
    )


@pytest.mark.parametrize("cli", sorted(CLIS))
def test_any_other_database_error_on_the_role_statement_also_stops_the_cli(
    cli: str, capsys: pytest.CaptureFixture[str]
) -> None:
    # Not a role refusal (no SQLSTATE: e.g. the connection dropped): the CLI's own fixed
    # database-error line, still non-zero and still nothing after it.
    run, role = CLIS[cli]
    engine = RecordingEngine(OperationalError("SET LOCAL ROLE", None, Exception(MARKER)))

    code = run(engine)
    captured = capsys.readouterr()

    assert code == 1
    assert captured.err.startswith("error: ") and captured.err.count("\n") == 1
    assert MARKER not in captured.err
    assert engine.statements == [f"SET LOCAL ROLE {role}"]
