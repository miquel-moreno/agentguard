"""The console's data layer: the only module of the console that touches the database.

It connects as `console_app`, whose role `agentguard_console` has no privilege on any table
in `public` (migration 0015, ADR-004 §4). In TASK-041 it only answers `/readyz`; the
accounts, the sessions and the throttle come in TASK-042.

The import guard (tests/unit/console/test_console_packaging.py) lets this module, and no
other one of the console, import two names of `agentguard.db` and two of SQLAlchemy. It
never imports `agentguard.persistence`.
"""

import asyncio
from typing import Protocol

from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError

from agentguard.config import Settings
from agentguard.console.readiness import READINESS_TIMEOUT_SECONDS
from agentguard.correlation import get_logger
from agentguard.db import EngineProbe, build_console_engine

logger = get_logger(__name__)


class ConsoleDatabase(Protocol):
    async def reachable(self) -> bool: ...


class ConsoleStore:
    def __init__(self, engine: Engine, timeout_seconds: float = READINESS_TIMEOUT_SECONDS):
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


def console_store(settings: Settings) -> ConsoleStore:
    """The store of the running console. Connects on first use, not here."""
    return ConsoleStore(build_console_engine(settings))
