"""Test pause points (ADR-002 "Required deterministic tests", TASK-012).

The transactions whose races ADR-002 specifies call `pause_point(<name>)` at fixed
places (after their locks, before their commit). Outside tests nothing is installed and
`pause_point` returns after one attribute check. A test installs a callback per point,
typically a `Gate` that signals "reached" and then blocks until the test releases it,
so a race is driven step by step instead of by sleeps.

Installation is refused unless AGENTGUARD_TEST_HOOKS=1 **and** AGENTGUARD_ENV=test
(`agentguard.config.pause_points_permitted`). The gateway, the executor and every CLI
also refuse to start with AGENTGUARD_TEST_HOOKS=1 in any other env
(`agentguard.config.refuse_test_hooks_outside_test`).

Callbacks run in the thread that reached the point, inside its open transaction. A
`Gate` never waits forever: past its timeout it raises `PausePointTimeoutError` in that
thread (which rolls its transaction back), and `wait_reached` raises in the test, so a
stuck test fails fast.

Fault injection (TASK-013, docs/FAULT_MATRIX.md): a `Crash` callback raises
`InjectedCrashError` at its point, so the transaction fails at that exact step and is
rolled back by its owner. It is a `SQLAlchemyError`: every caller handles it
exactly like a database failure at that step (the gateway answers 503, the executor 503,
the dispatcher reports DISPATCH_FAILED, the CLIs exit 1). That is the point: the test
proves what a real failure there leaves behind, through the real error paths.
"""

import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from types import MappingProxyType
from typing import Final

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from agentguard.config import Settings, pause_points_permitted

T1_AFTER_POLICY_LOCK: Final = "t1.after_policy_lock"
T1_BEFORE_COMMIT: Final = "t1.before_commit"
T2_AFTER_LOCKS: Final = "t2.after_locks"
T3_AFTER_LOCKS: Final = "t3.after_locks"
T4_AFTER_LOCKS: Final = "t4.after_locks"
T4_BEFORE_COMMIT: Final = "t4.before_commit"
RECONCILE_AFTER_LOCKS: Final = "reconcile.after_locks"
REVOKE_AFTER_POLICY_LOCK: Final = "revoke.after_policy_lock"
REVOKE_AFTER_SWEEP: Final = "revoke.after_sweep"
READ_AFTER_LOCKS: Final = "read.after_locks"
READ_BEFORE_COMMIT: Final = "read.before_commit"

POINTS: Final = frozenset(
    {
        T1_AFTER_POLICY_LOCK,
        T1_BEFORE_COMMIT,
        T2_AFTER_LOCKS,
        T3_AFTER_LOCKS,
        T4_AFTER_LOCKS,
        T4_BEFORE_COMMIT,
        RECONCILE_AFTER_LOCKS,
        REVOKE_AFTER_POLICY_LOCK,
        REVOKE_AFTER_SWEEP,
        READ_AFTER_LOCKS,
        READ_BEFORE_COMMIT,
    }
)

DEFAULT_GATE_TIMEOUT_SECONDS: Final = 10.0

Callback = Callable[[], None]


class PausePointsNotAllowedError(RuntimeError):
    """Pause points may only be installed with AGENTGUARD_TEST_HOOKS=1 and ENV=test."""

    def __init__(self) -> None:
        super().__init__("pause points need AGENTGUARD_TEST_HOOKS=1 and AGENTGUARD_ENV=test")


class PausePointTimeoutError(RuntimeError):
    """A gate was not reached, or not released, within its timeout."""


class _Registry:
    __slots__ = ("callbacks",)

    def __init__(self) -> None:
        self.callbacks: Mapping[str, Callback] | None = None


_REGISTRY: Final = _Registry()


def pause_point(name: str) -> None:
    """Run the callback installed for `name`, if any. Disabled: one attribute check."""
    callbacks = _REGISTRY.callbacks
    if callbacks is None:
        return
    callback = callbacks.get(name)
    if callback is not None:
        callback()


def installed_points() -> frozenset[str]:
    callbacks = _REGISTRY.callbacks
    return frozenset() if callbacks is None else frozenset(callbacks)


def install(callbacks: Mapping[str, Callback], settings: Settings | None = None) -> None:
    """Install `callbacks` (point name -> callable), replacing any installed set.

    Raises PausePointsNotAllowedError unless the settings (read from the environment
    when not given) permit pause points, and ValueError for an unknown point name.
    """
    try:
        resolved = settings if settings is not None else Settings()
    except ValidationError:
        raise PausePointsNotAllowedError from None
    if not pause_points_permitted(resolved):
        raise PausePointsNotAllowedError
    unknown = set(callbacks) - POINTS
    if unknown:
        raise ValueError(f"unknown pause points: {sorted(unknown)}")
    _REGISTRY.callbacks = MappingProxyType(dict(callbacks))


def uninstall() -> None:
    _REGISTRY.callbacks = None


@contextmanager
def installed(
    callbacks: Mapping[str, Callback], settings: Settings | None = None
) -> Iterator[None]:
    """Install `callbacks` for the duration of the block; always uninstall afterwards."""
    install(callbacks, settings)
    try:
        yield
    finally:
        uninstall()


class Gate:
    """A pause point callback that holds the first `times` callers until released.

    `wait_reached()` (test thread) waits until a caller is parked at the gate;
    `release()` lets every parked and future caller through. Both waits are bounded by
    `timeout`: a caller never parked past it (it raises PausePointTimeoutError, rolling
    its transaction back) and the test never hangs.
    """

    def __init__(self, timeout: float = DEFAULT_GATE_TIMEOUT_SECONDS, *, times: int = 1) -> None:
        self.timeout = timeout
        self._remaining = times
        self._lock = threading.Lock()
        self._reached = threading.Event()
        self._released = threading.Event()
        self.passed = 0  # callers that went through (held or not)

    def __call__(self) -> None:
        with self._lock:
            hold = self._remaining > 0 and not self._released.is_set()
            if hold:
                self._remaining -= 1
        if hold:
            self._reached.set()
            if not self._released.wait(self.timeout):
                raise PausePointTimeoutError("gate not released in time")
        with self._lock:
            self.passed += 1

    @property
    def reached(self) -> bool:
        return self._reached.is_set()

    def wait_reached(self, timeout: float | None = None) -> None:
        if not self._reached.wait(self.timeout if timeout is None else timeout):
            raise PausePointTimeoutError("gate not reached in time")

    def release(self) -> None:
        self._released.set()


class InjectedCrashError(SQLAlchemyError):
    """Raised by a `Crash` callback: a simulated database failure at a pause point."""


class Crash:
    """A pause point callback that raises InjectedCrashError for the first `times` callers.

    Later callers pass through, so a retry or a second transaction is not affected.
    `hits` counts the crashes raised.
    """

    def __init__(self, *, times: int = 1) -> None:
        self._remaining = times
        self._lock = threading.Lock()
        self.hits = 0

    def __call__(self) -> None:
        with self._lock:
            crash = self._remaining > 0
            if crash:
                self._remaining -= 1
                self.hits += 1
        if crash:
            raise InjectedCrashError("injected crash at a pause point")
