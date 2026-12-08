"""DB-free tests of the test pause points and the startup refusal (TASK-012).

- `pause_point` is a no-op unless callbacks are installed;
- installation needs AGENTGUARD_TEST_HOOKS=1 **and** AGENTGUARD_ENV=test;
- the gateway, the executor and every CLI refuse to start with AGENTGUARD_TEST_HOOKS=1
  outside AGENTGUARD_ENV=test, with a fixed message;
- a `Gate` holds and releases a caller, and never waits past its timeout;
- every named point is reached by the code it belongs to (checked statically).
"""

import ast
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

import agentguard
from agentguard import main as gateway_main
from agentguard import seed
from agentguard.cli import audit as audit_cli
from agentguard.cli import db as db_cli
from agentguard.cli import keys as keys_cli
from agentguard.cli import reconcile as reconcile_cli
from agentguard.cli import revoke as revoke_cli
from agentguard.cli.startup import TEST_HOOKS_REFUSED_MESSAGE
from agentguard.config import (
    TEST_HOOKS_OUTSIDE_TEST_MESSAGE,
    ConfigurationError,
    Settings,
    pause_points_permitted,
    refuse_test_hooks_outside_test,
)
from agentguard.executor import main as executor_main
from agentguard.testing import hooks
from agentguard.testing.hooks import (
    POINTS,
    Crash,
    Gate,
    InjectedCrashError,
    PausePointsNotAllowedError,
    PausePointTimeoutError,
    pause_point,
)

TOKEN = SecretStr("t" * 40)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv("AGENTGUARD_ENV", raising=False)
    monkeypatch.delenv("AGENTGUARD_TEST_HOOKS", raising=False)
    hooks.uninstall()
    yield
    hooks.uninstall()


def _test_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGUARD_ENV", "test")
    monkeypatch.setenv("AGENTGUARD_TEST_HOOKS", "1")


# --- settings ---------------------------------------------------------------------------------


def test_defaults_are_dev_without_hooks() -> None:
    settings = Settings()
    assert (settings.env, settings.test_hooks) == ("dev", False)
    assert not pause_points_permitted(settings)


@pytest.mark.parametrize("env", ["dev", "test", "prod"])
def test_the_three_environments(monkeypatch: pytest.MonkeyPatch, env: str) -> None:
    monkeypatch.setenv("AGENTGUARD_ENV", env)
    assert Settings().env == env


def test_an_unknown_environment_is_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGUARD_ENV", "staging")
    with pytest.raises(ValidationError):
        Settings()


@pytest.mark.parametrize(
    ("env", "test_hooks", "permitted"),
    [
        ("test", True, True),
        ("test", False, False),
        ("dev", True, False),
        ("prod", True, False),
        ("dev", False, False),
        ("prod", False, False),
    ],
)
def test_pause_points_need_both_settings(env: str, test_hooks: bool, permitted: bool) -> None:
    settings = Settings.model_validate({"env": env, "test_hooks": test_hooks})
    assert pause_points_permitted(settings) is permitted


@pytest.mark.parametrize("env", ["dev", "prod"])
def test_hooks_outside_test_are_refused_with_a_fixed_message(env: str) -> None:
    settings = Settings.model_validate({"env": env, "test_hooks": True})
    with pytest.raises(ConfigurationError) as excinfo:
        refuse_test_hooks_outside_test(settings)
    assert str(excinfo.value) == TEST_HOOKS_OUTSIDE_TEST_MESSAGE


@pytest.mark.parametrize(("env", "test_hooks"), [("test", True), ("prod", False), ("dev", False)])
def test_allowed_combinations_start(env: str, test_hooks: bool) -> None:
    refuse_test_hooks_outside_test(Settings.model_validate({"env": env, "test_hooks": test_hooks}))


# --- pause_point and installation -------------------------------------------------------------


def test_pause_point_is_a_no_op_when_nothing_is_installed() -> None:
    assert hooks.installed_points() == frozenset()
    for name in (*POINTS, "anything"):
        pause_point(name)  # returns, does nothing


def test_disabled_cost_is_a_single_attribute_check() -> None:
    # The function body starts with one attribute read and an `is None` return.
    source = Path(hooks.__file__).read_text(encoding="utf-8")
    function = next(
        node
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.FunctionDef) and node.name == "pause_point"
    )
    body = [n for n in function.body if not isinstance(n, ast.Expr)]  # skip the docstring
    first, second = body[0], body[1]
    assert isinstance(first, ast.Assign) and isinstance(first.value, ast.Attribute)
    assert isinstance(second, ast.If) and isinstance(second.body[0], ast.Return)


@pytest.mark.parametrize(
    ("env", "test_hooks"),
    [(None, None), ("test", None), (None, "1"), ("dev", "1"), ("prod", "1"), ("test", "0")],
)
def test_installation_is_refused_unless_both_variables_are_set(
    monkeypatch: pytest.MonkeyPatch, env: str | None, test_hooks: str | None
) -> None:
    if env is not None:
        monkeypatch.setenv("AGENTGUARD_ENV", env)
    if test_hooks is not None:
        monkeypatch.setenv("AGENTGUARD_TEST_HOOKS", test_hooks)
    calls: list[str] = []
    with pytest.raises(PausePointsNotAllowedError):
        hooks.install({hooks.T4_BEFORE_COMMIT: lambda: calls.append("x")})
    pause_point(hooks.T4_BEFORE_COMMIT)
    assert calls == []
    assert hooks.installed_points() == frozenset()


def test_installation_is_refused_with_invalid_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGUARD_ENV", "staging")
    monkeypatch.setenv("AGENTGUARD_TEST_HOOKS", "1")
    with pytest.raises(PausePointsNotAllowedError):
        hooks.install({})


def test_installed_callbacks_run_at_their_point_only(monkeypatch: pytest.MonkeyPatch) -> None:
    _test_env(monkeypatch)
    calls: list[str] = []
    with hooks.installed({hooks.T2_AFTER_LOCKS: lambda: calls.append("t2")}):
        assert hooks.installed_points() == {hooks.T2_AFTER_LOCKS}
        pause_point(hooks.T3_AFTER_LOCKS)
        pause_point(hooks.T2_AFTER_LOCKS)
        pause_point(hooks.T2_AFTER_LOCKS)
    pause_point(hooks.T2_AFTER_LOCKS)  # uninstalled when the block ends
    assert calls == ["t2", "t2"]


def test_an_unknown_point_name_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _test_env(monkeypatch)
    with pytest.raises(ValueError, match="unknown pause points"):
        hooks.install({"t9.nowhere": lambda: None})
    assert hooks.installed_points() == frozenset()


def test_installed_uninstalls_even_when_the_block_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _test_env(monkeypatch)
    with pytest.raises(RuntimeError), hooks.installed({hooks.T1_AFTER_POLICY_LOCK: lambda: None}):
        raise RuntimeError
    assert hooks.installed_points() == frozenset()


def test_the_points_are_the_agreed_ones() -> None:
    assert {
        "t1.after_policy_lock",
        "t1.before_commit",  # TASK-013 (fault matrix F2)
        "t2.after_locks",
        "t3.after_locks",
        "t4.after_locks",
        "t4.before_commit",
        "reconcile.after_locks",
        "revoke.after_policy_lock",
        "revoke.after_sweep",
        "read.after_locks",  # TASK-013 (transaction R)
        "read.before_commit",  # TASK-013 (fault matrix F15)
    } == POINTS


def _point_constants(tree: ast.AST) -> set[str]:
    names = {
        argument.id
        for call in ast.walk(tree)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.func.id == "pause_point"
        for argument in call.args
        if isinstance(argument, ast.Name)
    }
    return {getattr(hooks, name) for name in names}


def test_every_point_is_reached_by_its_transaction() -> None:
    src = Path(agentguard.__file__).resolve().parent
    expected = {
        "persistence/policies.py": {hooks.T1_AFTER_POLICY_LOCK},
        "persistence/actions.py": {hooks.T1_BEFORE_COMMIT},
        "persistence/reads.py": {hooks.READ_AFTER_LOCKS, hooks.READ_BEFORE_COMMIT},
        "persistence/approvals.py": {hooks.T2_AFTER_LOCKS},
        "persistence/grants.py": {hooks.T3_AFTER_LOCKS},
        "executor/service.py": {hooks.T4_AFTER_LOCKS, hooks.T4_BEFORE_COMMIT},
        "persistence/reconcile.py": {hooks.RECONCILE_AFTER_LOCKS},
        "persistence/revocation.py": {hooks.REVOKE_AFTER_POLICY_LOCK, hooks.REVOKE_AFTER_SWEEP},
    }
    found = {}
    for path in sorted(src.rglob("*.py")):
        if path.name == "hooks.py":
            continue
        points = _point_constants(ast.parse(path.read_text(encoding="utf-8")))
        if points:
            found[path.relative_to(src).as_posix()] = points
    assert found == expected


# --- Gate -------------------------------------------------------------------------------------


def _in_thread(target: Callable[[], None]) -> tuple[threading.Thread, list[BaseException]]:
    errors: list[BaseException] = []

    def run() -> None:
        try:
            target()
        except BaseException as error:  # reported to the test
            errors.append(error)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, errors


def test_a_gate_holds_the_caller_until_released() -> None:
    gate = Gate(timeout=5)
    thread, errors = _in_thread(gate)
    gate.wait_reached()
    assert gate.reached and thread.is_alive() and gate.passed == 0
    gate.release()
    thread.join(5)
    assert not thread.is_alive() and errors == [] and gate.passed == 1


def test_a_gate_holds_only_the_first_caller_by_default() -> None:
    gate = Gate(timeout=5)
    first, _ = _in_thread(gate)
    gate.wait_reached()
    gate_second, errors = _in_thread(gate)
    gate_second.join(5)
    assert not gate_second.is_alive() and errors == []  # passed straight through
    gate.release()
    first.join(5)
    assert gate.passed == 2


def test_a_gate_never_holds_past_its_timeout() -> None:
    gate = Gate(timeout=0.05)
    thread, errors = _in_thread(gate)
    thread.join(5)
    assert not thread.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], PausePointTimeoutError)


def test_waiting_for_a_gate_that_is_never_reached_fails_fast() -> None:
    with pytest.raises(PausePointTimeoutError):
        Gate(timeout=0.05).wait_reached()


def test_a_released_gate_lets_everyone_through() -> None:
    gate = Gate(timeout=5, times=3)
    gate.release()
    for _ in range(3):
        gate()
    assert gate.passed == 3 and not gate.reached


# --- Crash (TASK-013 fault injection) -----------------------------------------------------


def test_a_crash_raises_a_database_error_for_the_first_callers_only() -> None:
    crash = Crash(times=2)
    for _ in range(2):
        with pytest.raises(InjectedCrashError):
            crash()
    crash()  # later callers pass
    assert crash.hits == 2
    # Handled by every caller exactly like a database failure.
    assert issubclass(InjectedCrashError, SQLAlchemyError)


def test_a_crash_at_a_point_rolls_the_open_transaction_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A real SQLAlchemy transaction (in-memory SQLite, no server): the write before the
    # point is gone, because the injected error leaves `begin()` like any database error.
    _test_env(monkeypatch)
    engine = create_engine("sqlite://")
    try:
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE effects (id INTEGER PRIMARY KEY)"))
        crash = Crash()
        with hooks.installed({hooks.T4_BEFORE_COMMIT: crash}):
            with pytest.raises(InjectedCrashError), engine.begin() as connection:
                connection.execute(text("INSERT INTO effects (id) VALUES (1)"))
                pause_point(hooks.T4_BEFORE_COMMIT)
            with engine.begin() as connection:  # the point passes the second time
                connection.execute(text("INSERT INTO effects (id) VALUES (2)"))
                pause_point(hooks.T4_BEFORE_COMMIT)
        with engine.connect() as connection:
            rows = connection.execute(text("SELECT id FROM effects")).scalars().all()
        assert rows == [2]
        assert crash.hits == 1
    finally:
        engine.dispose()


# --- startup refusal --------------------------------------------------------------------------


@pytest.fixture
def hooks_outside_test(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGUARD_ENV", "prod")
    monkeypatch.setenv("AGENTGUARD_TEST_HOOKS", "1")


@pytest.mark.usefixtures("hooks_outside_test")
def test_the_gateway_refuses_to_start() -> None:
    with pytest.raises(ConfigurationError) as excinfo:
        gateway_main.create_app(Settings(executor_token=TOKEN))
    assert str(excinfo.value) == TEST_HOOKS_OUTSIDE_TEST_MESSAGE
    with pytest.raises(ConfigurationError):
        gateway_main.create_app()


@pytest.mark.usefixtures("hooks_outside_test")
def test_the_executor_refuses_to_start() -> None:
    with pytest.raises(ConfigurationError) as excinfo:
        executor_main.create_app(Settings(executor_token=TOKEN))
    assert str(excinfo.value) == TEST_HOOKS_OUTSIDE_TEST_MESSAGE


def test_the_services_start_in_the_test_env_with_hooks(monkeypatch: pytest.MonkeyPatch) -> None:
    _test_env(monkeypatch)
    assert gateway_main.create_app(Settings(executor_token=TOKEN)) is not None
    assert executor_main.create_app(Settings(executor_token=TOKEN)) is not None


_CLI_ARGS: list[tuple[str, Callable[[], object]]] = [
    ("audit", lambda: audit_cli.main(["trace", "--tenant", "acme", "--correlation", str(_ID)])),
    ("db", lambda: db_cli.main(["bootstrap-logins"])),
    ("keys", lambda: keys_cli.main(["revoke", "--prefix", "abcdefghijkl"])),
    ("reconcile", lambda: reconcile_cli.main(["run", "--dry-run"])),
    (
        "revoke",
        lambda: revoke_cli.main(
            [
                "action",
                "--tenant",
                "acme",
                "--request",
                str(_ID),
                "--reason-code",
                "OPERATOR_REQUEST",
                "--operator",
                "alice",
            ]
        ),
    ),
    ("seed", seed.main),
]
_ID = "00000000-0000-4000-8000-000000000001"


@pytest.mark.usefixtures("hooks_outside_test")
@pytest.mark.parametrize(("name", "start"), _CLI_ARGS, ids=[name for name, _ in _CLI_ARGS])
def test_every_cli_refuses_to_start(
    name: str, start: Callable[[], object], capsys: pytest.CaptureFixture[str]
) -> None:
    # Refused before any engine is built: nothing connects (no database in unit tests).
    with pytest.raises(SystemExit) as excinfo:
        start()
    captured = capsys.readouterr()
    assert excinfo.value.code == 2, name
    assert captured.out == ""
    assert captured.err.strip() == TEST_HOOKS_REFUSED_MESSAGE
