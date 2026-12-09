"""Run apps on real Uvicorn servers in threads, with the production log configuration
(`agentguard.serve.server_config`: the shared dict config, Uvicorn's access log off), and
capture everything they log (TASK-018).

`listen()` binds 127.0.0.1 on an ephemeral port (so a gateway can be built with its
executor's URL before either server starts); `serving((listener, app), ...)` runs one
server per pair under one logging setup and yields a `ServerLogs`: every log record (a
`RecordCapture` on the root logger and on every logger that does not propagate) and the
text the configured handlers wrote (their stream, stderr in production, is redirected
to a buffer). `real_server(app)` is the one-app shorthand. The global logging state is
restored afterwards. Waits are bounded; no sleeps.
"""

import io
import logging
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

import uvicorn
from starlette.types import ASGIApp

from agentguard.serve import server_config
from tests.support import RecordCapture

STARTUP_TIMEOUT_SECONDS = 10.0
SHUTDOWN_TIMEOUT_SECONDS = 10.0


@dataclass(frozen=True)
class Listener:
    sock: socket.socket
    host: str
    port: int

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"


@dataclass(frozen=True)
class ServerLogs:
    records: RecordCapture
    stream: io.StringIO  # what the production handlers wrote (stderr in production)

    def everything(self) -> str:
        rendered = "\n".join(self.records.render(r) for r in self.records.records)
        return f"{rendered}\n{self.stream.getvalue()}"


@dataclass(frozen=True)
class RunningServer(ServerLogs):
    listener: Listener

    @property
    def base_url(self) -> str:
        return self.listener.base_url


def listen() -> Listener:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    host, port = sock.getsockname()[:2]
    return Listener(sock, host, port)


@contextmanager
def preserved_logging() -> Iterator[None]:
    """Restore the root logger and every named logger after `logging.config` changes."""
    root = logging.getLogger()
    saved_root = (root.level, list(root.handlers), root.disabled)
    saved = {
        name: (logger.level, list(logger.handlers), logger.propagate, logger.disabled)
        for name, logger in logging.Logger.manager.loggerDict.items()
        if isinstance(logger, logging.Logger)
    }
    try:
        yield
    finally:
        root.setLevel(saved_root[0])
        root.handlers[:] = saved_root[1]
        root.disabled = saved_root[2]
        for name, logger in logging.Logger.manager.loggerDict.items():
            if not isinstance(logger, logging.Logger):
                continue
            level, handlers, propagate, disabled = saved.get(
                name, (logging.NOTSET, [], True, False)
            )
            logger.setLevel(level)
            logger.handlers[:] = handlers
            logger.propagate = propagate
            logger.disabled = disabled


def _capture_production_logging() -> ServerLogs:
    stream = io.StringIO()
    root = logging.getLogger()
    for handler in root.handlers:
        if isinstance(handler, logging.StreamHandler):
            handler.setStream(stream)
    capture = RecordCapture()
    root.addHandler(capture)
    for logger in logging.Logger.manager.loggerDict.values():
        if isinstance(logger, logging.Logger) and not logger.propagate:
            logger.addHandler(capture)
    return ServerLogs(capture, stream)


@contextmanager
def serving(*pairs: tuple[Listener, ASGIApp]) -> Iterator[ServerLogs]:
    with preserved_logging():
        # Every Config applies the dict config; capture only after the last one.
        configs = [
            (listener, server_config(app, host=listener.host, port=listener.port))
            for listener, app in pairs
        ]
        logs = _capture_production_logging()
        running: list[tuple[uvicorn.Server, threading.Thread, Listener]] = []
        try:
            for listener, config in configs:
                server = uvicorn.Server(config)
                thread = threading.Thread(
                    target=server.run, kwargs={"sockets": [listener.sock]}, daemon=True
                )
                thread.start()
                running.append((server, thread, listener))
                deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
                while not server.started:
                    if not thread.is_alive() or time.monotonic() > deadline:
                        raise AssertionError("the server did not start")
                    thread.join(0.01)
            yield logs
        finally:
            for server, _thread, _listener in running:
                server.should_exit = True
            for _server, thread, listener in running:
                thread.join(SHUTDOWN_TIMEOUT_SECONDS)
                listener.sock.close()
                assert not thread.is_alive(), "the server did not stop"


@contextmanager
def real_server(app: ASGIApp) -> Iterator[RunningServer]:
    listener = listen()
    with serving((listener, app)) as logs:
        yield RunningServer(logs.records, logs.stream, listener)


def raw_request(base: Listener | RunningServer, payload: bytes) -> bytes:
    """Send raw bytes (e.g. an invalid request line) and return the raw answer."""
    listener = base.listener if isinstance(base, RunningServer) else base
    with socket.create_connection((listener.host, listener.port), timeout=5) as connection:
        connection.sendall(payload)
        chunks: list[bytes] = []
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)
