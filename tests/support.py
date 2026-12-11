"""In-memory fakes and helpers shared by DB-free unit tests (and the owner-run real-server
log test, which reuses the log capture)."""

import logging
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from agentguard.executor.client import ExecutionResult

# The test client's own request log: httpx logs every URL it sends (query included) at
# INFO. That is the client side of the test, not the server under test; the production
# log configuration pins these loggers to WARNING (tests/unit/test_runtime_logging.py).
# httpx2/httpcore2 (TASK-030): with the demo agent's SDK installed in dev, Starlette's
# TestClient uses httpx2 instead of httpx; same client side, same rule.
CLIENT_SIDE_LOGGERS = ("httpx", "httpcore", "httpx2", "httpcore2")


class UnusedExecutor:
    """ExecutorClient for apps whose tests never dispatch: any call is a test failure."""

    def execute(self, grant_id: uuid.UUID, correlation_id: uuid.UUID) -> ExecutionResult:
        raise AssertionError(f"unexpected executor call for grant {grant_id}")

    def close(self) -> None:
        return None


class RecordCapture(logging.Handler):
    """Keeps every record it is handed, at every level."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []
        self._formatter = logging.Formatter("%(name)s %(levelname)s %(message)s")

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def render(self, record: logging.LogRecord) -> str:
        """Everything a handler could print for the record: the formatted line (with any
        exception text or stack), plus every attribute, extras included."""
        return f"{self._formatter.format(record)}\n{record.__dict__!r}"

    def containing(self, *needles: str) -> list[str]:
        """Rendered records that contain any of `needles`."""
        rendered = (self.render(r) for r in self.records)
        return [text for text in rendered if any(n in text for n in needles)]

    def named(self, name: str) -> list[logging.LogRecord]:
        return [r for r in self.records if r.name == name]


@contextmanager
def capture_all_logs() -> Iterator[RecordCapture]:
    """Capture every record of every logger: a handler on the root logger at DEBUG, also
    attached to any logger that does not propagate. Restores everything afterwards."""
    handler = RecordCapture()
    root = logging.getLogger()
    saved_root_level = root.level
    isolated = [
        logger
        for logger in logging.Logger.manager.loggerDict.values()
        if isinstance(logger, logging.Logger) and not logger.propagate
    ]
    client_side = [logging.getLogger(name) for name in CLIENT_SIDE_LOGGERS]
    saved_client_levels = [logger.level for logger in client_side]
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    for logger in isolated:
        logger.addHandler(handler)
    for logger in client_side:
        logger.setLevel(logging.WARNING)
    try:
        yield handler
    finally:
        root.removeHandler(handler)
        root.setLevel(saved_root_level)
        for logger in isolated:
            logger.removeHandler(handler)
        for logger, level in zip(client_side, saved_client_levels, strict=True):
            logger.setLevel(level)
