"""The gate that bounds expensive work (TASK-041; Amendment 1, DR-07), with a fake clock and
work that ends when the test says so."""

import asyncio
import threading
from collections.abc import Callable, Coroutine
from typing import Any

import pytest

from agentguard.console import passwords
from agentguard.console.work_gate import BUSY, WorkGate


class FakeClock:
    """`call_later` without time: `advance` runs what is due."""

    class Timer:
        def __init__(self, due: float, callback: Callable[[], None]) -> None:
            self.due, self.callback, self.cancelled = due, callback, False

        def cancel(self) -> None:
            self.cancelled = True

    def __init__(self) -> None:
        self.now = 0.0
        self.timers: list[FakeClock.Timer] = []

    def call_later(self, delay: float, callback: Callable[[], None]) -> "FakeClock.Timer":
        timer = FakeClock.Timer(self.now + delay, callback)
        self.timers.append(timer)
        return timer

    def advance(self, seconds: float) -> None:
        self.now += seconds
        for timer in [t for t in self.timers if t.due <= self.now and not t.cancelled]:
            self.timers.remove(timer)
            timer.callback()


class Work:
    """Blocking work, one at a time released by the test; it counts how many run at once."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._release = threading.Semaphore(0)
        self.running = 0
        self.peak = 0
        self.started: list[int] = []

    def job(self, number: int) -> Callable[[], int]:
        def run() -> int:
            with self._lock:
                self.running += 1
                self.peak = max(self.peak, self.running)
                self.started.append(number)
            assert self._release.acquire(timeout=10)
            with self._lock:
                self.running -= 1
            return number

        return run

    def finish(self, count: int = 1) -> None:
        self._release.release(count)


async def _until(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(10):
        while not condition():
            await asyncio.sleep(0.001)


async def _settle() -> None:
    for _ in range(10):
        await asyncio.sleep(0)


def _run(test: Coroutine[Any, Any, None]) -> None:
    asyncio.run(test)


def _gate(clock: FakeClock, *, running: int = 2, queued: int = 8) -> WorkGate:
    return WorkGate(running=running, queued=queued, wait_seconds=5.0, call_later=clock.call_later)


def test_two_run_eight_wait_and_the_next_is_busy_at_once() -> None:
    async def scenario() -> None:
        clock, work = FakeClock(), Work()
        gate = _gate(clock)
        tasks = [asyncio.create_task(gate.run(work.job(n))) for n in range(10)]
        await _until(lambda: work.running == 2 and gate.waiting == 8)
        assert await gate.run(work.job(99)) is BUSY  # no clock moved: refused, not queued
        work.finish(10)
        assert await asyncio.gather(*tasks) == list(range(10))
        assert work.peak == 2
        assert 99 not in work.started
        assert set(work.started[:2]) == {0, 1}
        assert gate.waiting == 0
        assert all(timer.cancelled for timer in clock.timers)

    _run(scenario())


def test_the_queue_is_served_in_order_of_arrival() -> None:
    async def scenario() -> None:
        work = Work()
        gate = _gate(FakeClock(), running=1)
        tasks = []
        for number in range(5):
            tasks.append(asyncio.create_task(gate.run(work.job(number))))
            await _settle()
        work.finish(5)
        await asyncio.gather(*tasks)
        assert work.started == [0, 1, 2, 3, 4]

    _run(scenario())


def test_a_waiter_gives_up_after_five_seconds_and_never_runs() -> None:
    async def scenario() -> None:
        clock, work = FakeClock(), Work()
        gate = _gate(clock, running=1)
        first = asyncio.create_task(gate.run(work.job(0)))
        await _until(lambda: work.running == 1)
        late = asyncio.create_task(gate.run(work.job(1)))
        await _settle()
        clock.advance(4.999)
        await _settle()
        assert not late.done()
        clock.advance(0.001)
        assert await late is BUSY
        assert gate.waiting == 0
        work.finish()
        assert await first == 0
        # The place that the late one did not take is free again.
        work.finish()
        assert await gate.run(work.job(2)) == 2
        assert work.started == [0, 2]

    _run(scenario())


def test_the_wait_does_not_limit_work_that_has_started() -> None:
    async def scenario() -> None:
        clock, work = FakeClock(), Work()
        gate = _gate(clock, running=1)
        task = asyncio.create_task(gate.run(work.job(0)))
        await _until(lambda: work.running == 1)
        clock.advance(60)
        await _settle()
        assert not task.done()
        work.finish()
        assert await task == 0

    _run(scenario())


def test_a_cancelled_caller_keeps_its_place_until_the_thread_ends() -> None:
    """Otherwise an abandoned sign-in would let a third hash run."""

    async def scenario() -> None:
        work = Work()
        gate = _gate(FakeClock(), running=1)
        gone = asyncio.create_task(gate.run(work.job(0)))
        await _until(lambda: work.running == 1)
        gone.cancel()
        with pytest.raises(asyncio.CancelledError):
            await gone
        following = asyncio.create_task(gate.run(work.job(1)))
        await _settle()
        assert (work.running, gate.waiting) == (1, 1)  # still the abandoned one
        work.finish(2)
        assert await following == 1
        assert work.peak == 1

    _run(scenario())


def test_a_cancelled_waiter_leaves_the_queue() -> None:
    async def scenario() -> None:
        work = Work()
        gate = _gate(FakeClock(), running=1, queued=1)
        first = asyncio.create_task(gate.run(work.job(0)))
        await _until(lambda: work.running == 1)
        waiter = asyncio.create_task(gate.run(work.job(1)))
        await _settle()
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        assert gate.waiting == 0
        replacement = asyncio.create_task(gate.run(work.job(2)))
        await _settle()
        work.finish(2)
        assert (await first, await replacement) == (0, 2)
        assert work.started == [0, 2]

    _run(scenario())


def test_a_place_given_to_a_waiter_cancelled_at_that_moment_is_passed_on() -> None:
    async def scenario() -> None:
        work = Work()
        gate = _gate(FakeClock(), running=1)
        assert await gate._enter() is True
        waiter = asyncio.create_task(gate.run(work.job(1)))
        await _settle()
        gate._release()  # the place is the waiter's now, but it has not woken up yet
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        work.finish()
        assert await gate.run(work.job(2)) == 2
        assert work.started == [2]

    _run(scenario())


def test_failing_work_frees_its_place_and_raises() -> None:
    def fail() -> None:
        raise ValueError("fixed")

    async def scenario() -> None:
        gate = _gate(FakeClock(), running=1, queued=0)
        for _ in range(3):
            with pytest.raises(ValueError, match="fixed"):
                await gate.run(fail)
        assert await gate.run(lambda: 1) == 1

    _run(scenario())


def test_the_default_clock_is_the_event_loops() -> None:
    async def scenario() -> None:
        work = Work()
        gate = WorkGate(running=1, queued=1, wait_seconds=0.01)
        first = asyncio.create_task(gate.run(work.job(0)))
        await _until(lambda: work.running == 1)
        assert await gate.run(work.job(1)) is BUSY
        work.finish()
        assert await first == 0

    _run(scenario())


@pytest.mark.parametrize(
    ("running", "queued", "wait"), [(0, 8, 5.0), (2, -1, 5.0), (2, 8, 0.0), (2, 8, -1.0)]
)
def test_impossible_limits_are_refused(running: int, queued: int, wait: float) -> None:
    with pytest.raises(ValueError, match="invalid limits"):
        WorkGate(running=running, queued=queued, wait_seconds=wait)


def test_the_consoles_limits() -> None:
    limits = (
        passwords.MAX_RUNNING_HASHES,
        passwords.MAX_QUEUED_HASHES,
        passwords.MAX_WAIT_SECONDS,
    )
    assert limits == (2, 8, 5.0)
    gate = passwords.new_password_gate()
    assert (gate._free, gate._queued, gate._wait_seconds) == limits
    assert passwords.new_password_gate() is not gate  # the process makes one and keeps it
