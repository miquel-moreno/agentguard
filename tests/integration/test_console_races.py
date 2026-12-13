"""Integration (owner-run): the console's credentials and sessions under concurrency, driven by
pause points (TASK-042; ADR-004 §6, Amendment 1 DR-02 and DR-07).

Every race ends with the same question to both services: which sessions are good? The
gateway's side of it is `GET /internal/v1/console/session`.

The pause points are in a subclass of the console's store (`console_support.PausingStore`).
No test sleeps to time a race: a transaction is held, the other one is seen waiting in
`pg_stat_activity`, and then the first one goes on.
"""

import secrets
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor

import argon2
import pytest
from sqlalchemy import Engine, text

from agentguard.console.passwords import Passwords
from agentguard.console.session import token_hash
from agentguard.console.store import Failure
from agentguard.domain.accounts import (
    SignInReason,
    account_throttle_key,
    source_throttle_key,
)
from agentguard.persistence.accounts import DisableResult, disable_account
from agentguard.testing.hooks import Gate
from tests.integration.console_support import (
    OPERATOR,
    Browser,
    PausingStore,
    Person,
    Stack,
    new_password,
    serving_stack,
)
from tests.integration.revocation_support import (
    as_admin,
    enable_pause_points,
    scalar,
    wait_for_row_lock_waiters,
)
from tests.integration.services import Tenant, make_tenant

pytestmark = pytest.mark.integration

TIMEOUT = 30


@pytest.fixture(autouse=True)
def _hooks(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from enable_pause_points(monkeypatch)


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    as_admin(module_engine, "DELETE FROM console.sign_in_throttle")
    return make_tenant(module_engine)


@pytest.fixture
def stack(tenant: Tenant, console_engine: Engine, gateway_engine: Engine) -> Iterator[Stack]:
    with serving_stack(console_engine, gateway_engine) as running:
        yield running


@pytest.fixture
def alice(module_engine: Engine, tenant: Tenant) -> Person:
    return Person(module_engine, tenant)


@pytest.fixture
def pool() -> Iterator[ThreadPoolExecutor]:
    with ThreadPoolExecutor(max_workers=16) as threads:
        yield threads


def _signed_in(stack: Stack, person: Person) -> Browser:
    browser = Browser(stack)
    assert browser.sign_in(person.login, person.password).status == 303
    return browser


def _held[T](
    stack: Stack, pool: ThreadPoolExecutor, point: str, work: Callable[[], T]
) -> tuple[Gate, Future[T]]:
    """Start `work` and wait until its transaction is parked at `point`."""
    gate = Gate()
    stack.store.points = {point: gate}
    future = pool.submit(work)
    gate.wait_reached()
    return gate, future


def _meeting(callers: int) -> Callable[[], None]:
    """A pause point that lets `callers` threads go on together."""
    barrier = threading.Barrier(callers)

    def meet() -> None:
        barrier.wait(TIMEOUT)

    return meet


def _disable(person: Person) -> None:
    result = disable_account(
        person.admin,
        tenant_slug=person.tenant.slug,
        login_name=person.login,
        operator=OPERATOR,
    )
    assert result is DisableResult.DISABLED


def _refused_by_both(stack: Stack, browser: Browser) -> None:
    token = browser.cookie
    assert token is not None
    assert not stack.admitted_by_gateway(token)
    assert browser.get().location == "/es/sign-in?ended=1"


# --- 1. the old password was verified, then the account was reset -------------------------


def test_a_reset_between_the_check_and_the_sign_in(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor
) -> None:
    browser = Browser(stack)
    gate, attempt = _held(
        stack, pool, "sign_in.before", lambda: browser.sign_in(alice.login, alice.password)
    )
    temporary = alice.reset()
    gate.release()
    assert attempt.result(TIMEOUT).status == 403
    assert browser.cookie is None and alice.sessions() == []
    assert alice.events() == [("sign_in.failed", "CREDENTIALS_CHANGED")]
    assert alice.failures() == 0  # the password had been right: never part of the 100
    assert Browser(stack).sign_in(alice.login, temporary).location == "/es/password"


def test_a_reset_that_waits_for_a_sign_in_ends_its_session(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor, module_engine: Engine
) -> None:
    browser = Browser(stack)
    gate, attempt = _held(
        stack, pool, "sign_in.before_commit", lambda: browser.sign_in(alice.login, alice.password)
    )
    reset = pool.submit(alice.reset)
    wait_for_row_lock_waiters(module_engine)
    gate.release()
    assert attempt.result(TIMEOUT).status == 303
    reset.result(TIMEOUT)
    _refused_by_both(stack, browser)
    assert [s.revoke_reason for s in alice.sessions()] == ["ACCOUNT_RESET"]


# --- 2. a reset against a password change, and against a rehash ---------------------------


def test_a_reset_just_before_a_password_change(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor
) -> None:
    browser = _signed_in(stack, alice)
    old, chosen = browser.cookie, new_password()
    gate, change = _held(
        stack, pool, "change.before", lambda: browser.change_password(alice.password, chosen)
    )
    temporary = alice.reset()
    gate.release()
    assert change.result(TIMEOUT).location == "/es/sign-in?ended=1"
    assert browser.cookie is None
    row = alice.row()
    assert (row.must_change_password, row.credential_generation) == (True, 2)
    assert alice.live_sessions() == 0 and not stack.admitted_by_gateway(old)
    assert Browser(stack).sign_in(alice.login, chosen).status == 403
    assert Browser(stack).sign_in(alice.login, temporary).status == 303


def test_a_reset_that_waits_for_a_password_change_wins(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor, module_engine: Engine
) -> None:
    browser = _signed_in(stack, alice)
    chosen = new_password()
    gate, change = _held(
        stack, pool, "change.after_locks", lambda: browser.change_password(alice.password, chosen)
    )
    reset = pool.submit(alice.reset)
    wait_for_row_lock_waiters(module_engine)
    gate.release()
    assert change.result(TIMEOUT).location == "/es/"
    temporary = reset.result(TIMEOUT)
    _refused_by_both(stack, browser)  # the session the change had opened
    assert alice.row().credential_generation == 3
    assert [s.revoke_reason for s in alice.sessions()] == ["PASSWORD_CHANGED", "ACCOUNT_RESET"]
    assert Browser(stack).sign_in(alice.login, chosen).status == 403
    assert Browser(stack).sign_in(alice.login, temporary).status == 303


def test_a_rehash_never_brings_an_old_password_back(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor
) -> None:
    old = argon2.PasswordHasher(time_cost=2, memory_cost=65536, parallelism=4)
    as_admin(
        alice.admin,
        "UPDATE console.accounts SET password_hash = :h WHERE login_name = :l",
        h=old.hash(alice.password),
        l=alice.login,
    )
    browser = Browser(stack)
    gate, attempt = _held(
        stack, pool, "rehash.before", lambda: browser.sign_in(alice.login, alice.password)
    )
    temporary = alice.reset()
    stored = alice.row().password_hash
    gate.release()
    assert attempt.result(TIMEOUT).status == 303  # it was committed before the reset
    assert alice.row().password_hash == stored
    _refused_by_both(stack, browser)
    assert Browser(stack).sign_in(alice.login, alice.password).status == 403
    assert Browser(stack).sign_in(alice.login, temporary).status == 303


def test_two_password_changes_at_once(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor
) -> None:
    """Two tabs, and both had the current password checked. One change happens, and one
    session is left: its own."""
    late = _signed_in(stack, alice)
    first = Browser(stack)
    first.cookie = late.cookie
    one, other = new_password(), new_password()
    gate, second_change = _held(
        stack, pool, "change.before", lambda: late.change_password(alice.password, other)
    )
    assert first.change_password(alice.password, one).location == "/es/"
    gate.release()
    assert second_change.result(TIMEOUT).location == "/es/sign-in?ended=1"
    assert alice.live_sessions() == 1 and first.on_home()
    assert alice.row().credential_generation == 2
    assert Browser(stack).sign_in(alice.login, other).status == 403


# --- 3. a sign-in against `disable` -------------------------------------------------------


def test_a_disable_between_the_check_and_the_sign_in(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor
) -> None:
    browser = Browser(stack)
    gate, attempt = _held(
        stack, pool, "sign_in.before", lambda: browser.sign_in(alice.login, alice.password)
    )
    _disable(alice)
    gate.release()
    assert attempt.result(TIMEOUT).status == 403
    assert alice.sessions() == []


def test_a_disable_that_waits_for_a_sign_in_ends_its_session(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor, module_engine: Engine
) -> None:
    browser = Browser(stack)
    gate, attempt = _held(
        stack, pool, "sign_in.before_commit", lambda: browser.sign_in(alice.login, alice.password)
    )
    disable = pool.submit(_disable, alice)
    wait_for_row_lock_waiters(module_engine)
    gate.release()
    assert attempt.result(TIMEOUT).status == 303
    disable.result(TIMEOUT)
    _refused_by_both(stack, browser)


# --- 4. the idle extension never revives --------------------------------------------------


def _half_used(stack: Stack, person: Person) -> Browser:
    """A session whose idle expiry may move."""
    browser = _signed_in(stack, person)
    assert browser.cookie is not None
    as_admin(
        person.admin,
        "UPDATE console.sessions SET idle_expires_at = clock_timestamp() + interval '10 min' "
        "WHERE token_hash = :h",
        h=token_hash(browser.cookie),
    )
    return browser


def test_an_extension_that_waits_for_a_sign_out(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor, module_engine: Engine
) -> None:
    browser = _half_used(stack, alice)
    other_tab = Browser(stack)
    token = other_tab.cookie = browser.cookie
    gate, leaving = _held(stack, pool, "sign_out.before_commit", lambda: browser.post("sign-out"))
    extending = pool.submit(other_tab.post, "session/extend", {"next": "/es/"})
    wait_for_row_lock_waiters(module_engine)
    [before] = alice.sessions()
    gate.release()
    assert leaving.result(TIMEOUT).status == 303
    extending.result(TIMEOUT)
    [session] = alice.sessions()
    assert session.revoke_reason == "SIGN_OUT"
    assert session.idle_expires_at == before.idle_expires_at
    assert not stack.admitted_by_gateway(token)


def test_a_sign_out_that_waits_for_an_extension(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor, module_engine: Engine
) -> None:
    browser = _half_used(stack, alice)
    other_tab = Browser(stack)
    token = other_tab.cookie = browser.cookie
    stay = {"next": "/es/"}
    gate, extending = _held(
        stack, pool, "extend.before_commit", lambda: other_tab.post("session/extend", stay)
    )
    leaving = pool.submit(browser.post, "sign-out")
    wait_for_row_lock_waiters(module_engine)
    gate.release()
    extending.result(TIMEOUT)
    assert leaving.result(TIMEOUT).status == 303
    assert alice.live_sessions() == 0 and not stack.admitted_by_gateway(token)


def test_an_extension_that_waits_past_the_expiry(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor, module_engine: Engine
) -> None:
    """The lock is let go without any change to the row, so the database has no reason to
    judge the row again: the statement itself must come after the wait."""
    browser = _half_used(stack, alice)
    token = browser.cookie
    assert token is not None
    [session] = alice.sessions()
    gate, extending = _held(
        stack, pool, "extend.before", lambda: browser.post("session/extend", {"next": "/es/"})
    )
    as_admin(
        module_engine,
        "UPDATE console.sessions SET idle_expires_at = clock_timestamp() + interval '1500 ms' "
        "WHERE id = :s",
        s=session.id,
    )
    with module_engine.connect() as holder:
        holder.execute(
            text("SELECT id FROM console.sessions WHERE id = :s FOR UPDATE"), {"s": session.id}
        )
        gate.release()
        wait_for_row_lock_waiters(module_engine)
        deadline = time.monotonic() + 4.0  # less than the 5 s lock_timeout
        expired = "SELECT idle_expires_at <= clock_timestamp() FROM console.sessions WHERE id = :s"
        while not scalar(module_engine, expired, s=session.id):
            assert time.monotonic() < deadline
            time.sleep(0.02)  # polling a condition, not timing the race
        holder.rollback()
    extending.result(TIMEOUT)
    assert scalar(module_engine, expired, s=session.id) is True
    browser.cookie = token
    _refused_by_both(stack, browser)


def test_parallel_extensions_move_the_expiry_once(stack: Stack, alice: Person) -> None:
    browser = _half_used(stack, alice)
    store = stack.store
    store.points = {"extend.before": _meeting(8)}
    [session] = alice.sessions()
    with ThreadPoolExecutor(max_workers=8) as threads:
        moved = list(threads.map(lambda _: store._extend(session.id, 1800), range(8)))
    assert sum(m is not None for m in moved) == 1
    store.points = {}
    assert browser.on_home()


# --- 8. parallel failures -----------------------------------------------------------------


def _record_at_once(store: PausingStore, person: Person, callers: int) -> list[bool]:
    """`callers` wrong passwords that were all checked before the first one is counted."""
    store.points = {"failure.before": _meeting(callers)}
    row = person.row()

    def record(number: int) -> bool:
        failure = Failure(
            reason=SignInReason.WRONG_PASSWORD,
            source_key=source_throttle_key(f"198.51.100.{number}"),
            account_key=account_throttle_key(person.login),
            verified=True,
            account_id=row.id,
            tenant_id=row.tenant_id,
        )
        return store._record_failure(failure, uuid.uuid4())

    with ThreadPoolExecutor(max_workers=callers) as threads:
        counted = list(threads.map(record, range(callers)))
    store.points = {}
    return counted


def test_parallel_wrong_passwords_cross_5_once(stack: Stack, alice: Person) -> None:
    counted = _record_at_once(stack.store, alice, 12)
    assert sum(counted) == 5 and alice.failures() == 5
    assert sorted(alice.events()) == [
        *[("sign_in.failed", "WRONG_PASSWORD")] * 5,
        *[("sign_in.throttled", "ACCOUNT_WAIT")] * 7,
    ]
    assert Browser(stack).sign_in(alice.login, alice.password).status == 429


def test_parallel_wrong_passwords_cross_100_once(
    stack: Stack, alice: Person, module_engine: Engine
) -> None:
    alice.set_failures(99)
    counted = _record_at_once(stack.store, alice, 12)
    assert sum(counted) == 1 and alice.failures() == 100
    as_admin(module_engine, "UPDATE console.sign_in_throttle SET blocked_until = NULL")
    _record_at_once(stack.store, alice, 4)
    assert alice.failures() == 100


def test_parallel_wrong_passwords_over_http(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor
) -> None:
    def attempt(_number: int) -> int:
        return Browser(stack).sign_in(alice.login, new_password()).status

    statuses = [status for _ in range(3) for status in pool.map(attempt, range(8))]
    assert statuses.count(403) == 5 and statuses.count(429) == 19
    assert alice.failures() == 5


def test_a_good_password_that_was_checked_before_the_wait_began(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor
) -> None:
    """The wait is judged again under the lock."""
    browser = Browser(stack)
    gate, attempt = _held(
        stack, pool, "sign_in.before", lambda: browser.sign_in(alice.login, alice.password)
    )
    for _ in range(5):
        assert Browser(stack).sign_in(alice.login, new_password()).status == 403
    gate.release()
    assert attempt.result(TIMEOUT).status == 429
    assert alice.sessions() == [] and alice.failures() == 5


def test_parallel_wrong_current_passwords_cross_5_once(stack: Stack, alice: Person) -> None:
    """The password page (TASK-043): 12 wrong ones, all checked before one is counted."""
    browser = _signed_in(stack, alice)
    store, row = stack.store, alice.row()
    store.points = {"wrong_password.before": _meeting(12)}
    key = account_throttle_key(alice.login)
    with ThreadPoolExecutor(max_workers=12) as threads:
        counted = list(
            threads.map(
                lambda _: store._record_wrong_password(row.id, key, uuid.uuid4()), range(12)
            )
        )
    store.points = {}
    assert sum(counted) == 5 and alice.failures() == 5
    assert sorted(alice.events()) == [
        *[("password.refused", "ACCOUNT_WAIT")] * 7,
        *[("password.refused", "WRONG_PASSWORD")] * 5,
        ("sign_in.succeeded", "FULL_SESSION"),
    ]
    assert browser.change_password(alice.password, new_password()).status == 429


def test_a_good_current_password_that_was_checked_before_the_wait_began(
    stack: Stack, alice: Person, pool: ThreadPoolExecutor
) -> None:
    """Judged again under the account's lock: the answer does not say that it was right."""
    browser = _signed_in(stack, alice)
    other_tab = Browser(stack)
    other_tab.cookie = browser.cookie
    gate, change = _held(
        stack,
        pool,
        "change.before",
        lambda: browser.change_password(alice.password, new_password()),
    )
    for _ in range(5):
        assert other_tab.change_password(new_password(), new_password()).status == 422
    gate.release()
    assert change.result(TIMEOUT).status == 429
    assert alice.row().credential_generation == 1 and alice.failures() == 5
    assert browser.on_home()


# --- 9. the hashing gate ------------------------------------------------------------------


class _HeldHasher:
    """The real Argon2id, not before it is told to go on."""

    def __init__(self) -> None:
        self.go_on = threading.Event()
        self._real = argon2.PasswordHasher()

    def hash(self, password: bytes) -> str:
        return self._real.hash(password)

    def verify(self, hash: str, password: bytes) -> bool:
        assert self.go_on.wait(TIMEOUT)
        return self._real.verify(hash, password)


def test_parallel_sign_ins_at_the_limits_of_the_hashing_gate(
    tenant: Tenant,
    alice: Person,
    console_engine: Engine,
    gateway_engine: Engine,
    pool: ThreadPoolExecutor,
) -> None:
    """2 run, 8 wait, and the rest get the busy page at once and leave no trace."""
    hasher = _HeldHasher()
    dummy = argon2.PasswordHasher().hash(secrets.token_bytes(16))
    with serving_stack(console_engine, gateway_engine, Passwords(hasher, dummy)) as stack:
        browsers = [Browser(stack) for _ in range(13)]
        attempts = [pool.submit(b.sign_in, alice.login, alice.password) for b in browsers]
        deadline = time.monotonic() + 4.0  # less than the 5 s a place in the queue lasts
        while sum(attempt.done() for attempt in attempts) < 3:
            assert time.monotonic() < deadline
            time.sleep(0.02)
        hasher.go_on.set()
        statuses = [attempt.result(TIMEOUT).status for attempt in attempts]
        assert statuses.count(503) == 3 and statuses.count(303) == 10
        for browser, status in zip(browsers, statuses, strict=True):
            assert (browser.cookie is not None) == (status == 303)
            if browser.cookie is not None:
                assert stack.admitted_by_gateway(browser.cookie)
    assert len(alice.events()) == len(alice.sessions()) == 10
    assert alice.failures() == 0
