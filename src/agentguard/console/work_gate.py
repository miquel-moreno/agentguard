"""A bound on expensive work: how many run, how many wait, and for how long (DR-07).

`WorkGate.run` runs a blocking function in a thread. At most `running` functions run at
once; at most `queued` callers wait for a place, in order of arrival, each for at most
`wait_seconds`. A caller who finds the queue full, or waits too long, gets `BUSY` and its
function never runs.

- **Scope: one gate bounds one process and one event loop.** The console runs one process
  with one worker, so its gate is the bound of the service. A second process would have
  its own gate, and the limits would add up.
- A place is held until the function has really ended. A cancelled caller (the browser went
  away) does not free it early, because a thread cannot be stopped: otherwise more than
  `running` functions could run at once.
- `call_later` is the event loop's, replaced by a fake clock in the tests.
"""

import asyncio
from collections import deque
from collections.abc import Callable
from enum import Enum
from typing import Final, Protocol


class Busy(Enum):
    """No place in time: the caller did no work (TASK-042 maps it to the 503 page)."""

    BUSY = "busy"


BUSY: Final = Busy.BUSY


class Timer(Protocol):
    def cancel(self) -> None: ...


CallLater = Callable[[float, Callable[[], None]], Timer]


def _loop_call_later(delay: float, callback: Callable[[], None]) -> Timer:
    return asyncio.get_running_loop().call_later(delay, callback)


class WorkGate:
    def __init__(
        self,
        *,
        running: int,
        queued: int,
        wait_seconds: float,
        call_later: CallLater = _loop_call_later,
    ) -> None:
        if running < 1 or queued < 0 or wait_seconds <= 0:
            raise ValueError("invalid limits")
        self._free = running
        self._queued = queued
        self._wait_seconds = wait_seconds
        self._call_later = call_later
        # True: the place is yours. False: time is up.
        self._waiters: deque[asyncio.Future[bool]] = deque()

    @property
    def waiting(self) -> int:
        return len(self._waiters)

    def _release(self) -> None:
        """Hand the place to the first waiter, or keep it free."""
        while self._waiters:
            waiter = self._waiters.popleft()
            if not waiter.done():
                waiter.set_result(True)
                return
        self._free += 1

    async def _enter(self) -> bool:
        if self._free > 0:  # then nobody waits: a freed place goes to the first waiter
            self._free -= 1
            return True
        if len(self._waiters) >= self._queued:
            return False
        waiter: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        self._waiters.append(waiter)

        def time_is_up() -> None:
            if not waiter.done():
                self._waiters.remove(waiter)
                waiter.set_result(False)

        timer = self._call_later(self._wait_seconds, time_is_up)
        try:
            return await waiter
        except asyncio.CancelledError:
            if waiter.done() and not waiter.cancelled() and waiter.result():
                self._release()  # the place came at the same moment: pass it on
            elif waiter in self._waiters:
                self._waiters.remove(waiter)
            raise
        finally:
            timer.cancel()

    async def run[T](self, work: Callable[[], T]) -> T | Busy:
        if not await self._enter():
            return BUSY
        try:
            task = asyncio.get_running_loop().run_in_executor(None, work)
        except BaseException:
            self._release()
            raise
        task.add_done_callback(lambda _done: self._release())
        return await asyncio.shield(task)
