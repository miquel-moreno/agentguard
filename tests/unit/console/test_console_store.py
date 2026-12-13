"""The console's data layer (TASK-041): the login it builds, and the readiness check."""

import asyncio
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from sqlalchemy.exc import OperationalError

from agentguard import db
from agentguard.config import ConfigurationError, Settings
from agentguard.console import store
from agentguard.console.store import ConsoleStore, console_store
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


@pytest.mark.parametrize("login", ["agentguard", "gateway_app", "executor_app"])
def test_the_engine_of_any_other_login_is_refused(login: str) -> None:
    given = Settings.model_validate({"console_database_url": database_url(login)})
    with pytest.raises(ConfigurationError):
        db.build_console_engine(given)
    with pytest.raises(ConfigurationError):
        store.console_store(Settings.model_validate({"console_database_url": None}))
