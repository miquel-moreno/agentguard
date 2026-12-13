"""The console's collaborators for the unit tests of TASK-042: a store in memory, a hasher
that only counts, and a gateway.

`MemoryDatabase` follows the rules of `agentguard.console.store` with a clock that the test
moves. It shows what the console does with a store that keeps its word; that the real
statements keep it is shown against PostgreSQL in `tests/integration/test_console_sessions.py`
and `test_console_races.py`.
"""

import base64
import hashlib
import secrets
import uuid
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta

from argon2.exceptions import VerifyMismatchError

from agentguard.console.gateway import (
    GatewayReviewer,
    GatewaySession,
    GatewayTenant,
    SessionEnded,
)
from agentguard.console.passwords import Passwords
from agentguard.console.session import token_hash
from agentguard.console.store import (
    AccountRow,
    Failure,
    Lifetime,
    Lookup,
    PasswordChange,
    SignIn,
    StoredSession,
    ThrottleKeys,
)
from agentguard.domain.accounts import (
    ACCOUNT_FAILURE_LIMIT,
    FIRST_WAIT_SECONDS,
    HARD_STOP_FAILURES,
    LONGEST_WAIT_SECONDS,
    SOURCE_FAILURE_LIMIT,
    SOURCE_WINDOW_SECONDS,
    UNVERIFIED_FAILURES_CAP,
    AccountStatus,
    SessionKind,
    SignInReason,
)
from agentguard.domain.sessions import (
    SESSION_EXTENSION_INTERVAL_SECONDS,
    ReviewerStanding,
    SessionSnapshot,
)

START = datetime(2026, 12, 13, 9, 0, tzinfo=UTC)


def made_up_password() -> str:
    """24 characters that no rule refuses, new in each run: never a literal in a test, which
    the secret scan would report."""
    return secrets.token_hex(12)


class CountingHasher:
    """Strings with the form and the parameters of our Argon2id hashes, made with SHA-256."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def hash(self, password: bytes, time_cost: int = 3) -> str:
        self.calls.append("hash")
        return self.encoded(password, time_cost)

    @staticmethod
    def encoded(password: bytes, time_cost: int = 3) -> str:
        salt = base64.b64encode(bytes(16)).decode().rstrip("=")
        digest = base64.b64encode(hashlib.sha256(password).digest()).decode().rstrip("=")
        return f"$argon2id$v=19$m=65536,t={time_cost},p=4${salt}${digest}"

    def verify(self, hash: str, password: bytes) -> bool:
        self.calls.append("verify")
        if hash.rsplit("$", 1)[1] != self.encoded(password).rsplit("$", 1)[1]:
            raise VerifyMismatchError
        return True


def fake_passwords(hasher: CountingHasher) -> Passwords:
    return Passwords(hasher, dummy_hash=hasher.encoded(secrets.token_bytes(16)))


@dataclass
class FakeAccount:
    login: str = field(repr=False)
    password_hash: str = field(repr=False)
    status: AccountStatus = AccountStatus.ACTIVE
    must_change: bool = False
    temporary_expires_at: datetime | None = None
    generation: int = 1
    account_id: uuid.UUID = field(default_factory=uuid.uuid4)
    tenant_id: uuid.UUID = field(default_factory=uuid.uuid4)


@dataclass
class FakeSession:
    account: FakeAccount
    token_hash: str
    kind: SessionKind
    generation: int
    idle_expires_at: datetime
    absolute_expires_at: datetime
    revoked: str | None = None
    session_id: uuid.UUID = field(default_factory=uuid.uuid4)


@dataclass
class Counter:
    failures: int = 0
    blocked_until: datetime | None = None
    updated_at: datetime = START


@dataclass(frozen=True)
class Event:
    event_type: str
    reason_code: str
    account_id: uuid.UUID | None
    tenant_id: uuid.UUID | None


class MemoryDatabase:
    def __init__(self) -> None:
        self.now = START
        self.accounts: dict[str, FakeAccount] = {}
        self.sessions: list[FakeSession] = []
        self.counters: dict[tuple[str, str], Counter] = {}
        self.events: list[Event] = []
        self.calls: list[str] = []
        self.extended: list[uuid.UUID] = []
        self.error: Exception | None = None
        self.up = True

    # --- for the tests --------------------------------------------------------------------

    def add(self, login: str, password: str, **changes: object) -> FakeAccount:
        account = FakeAccount(login, CountingHasher.encoded(password.encode("utf-8")))
        self.accounts[login] = replace(account, **changes)  # type: ignore[arg-type]
        return self.accounts[login]

    def open_session(
        self, account: FakeAccount, kind: SessionKind = SessionKind.FULL
    ) -> tuple[str, FakeSession]:
        """A live session without signing in: (token, session)."""
        token = secrets.token_urlsafe(32)
        session = FakeSession(
            account,
            token_hash(token),
            kind,
            account.generation,
            self.now + timedelta(seconds=1800),
            self.now + timedelta(seconds=28800),
        )
        self.sessions.append(session)
        return token, session

    def wait(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)

    def _event(self, kind: str, reason: str, account: FakeAccount | AccountRow | None) -> None:
        ids = (None, None) if account is None else (account.account_id, account.tenant_id)
        self.events.append(Event(kind, reason, *ids))

    def _call(self, name: str) -> None:
        self.calls.append(name)
        if self.error is not None:
            raise self.error

    def _blocked(self, kind: str, key: str) -> bool:
        until = self.counters.get((kind, key), Counter()).blocked_until
        return until is not None and until > self.now

    def _count(self, kind: str, key: str, limit: int, cap: int, window: int | None) -> bool:
        if self._blocked(kind, key):
            return False
        counter = self.counters.setdefault((kind, key), Counter(updated_at=self.now))
        if window is not None and counter.updated_at < self.now - timedelta(seconds=window):
            counter.failures = 0
        counter.failures = max(counter.failures, min(counter.failures + 1, cap))
        counter.blocked_until = None
        if counter.failures >= limit:
            wait = min(FIRST_WAIT_SECONDS * 2 ** (counter.failures - limit), LONGEST_WAIT_SECONDS)
            counter.blocked_until = self.now + timedelta(seconds=wait)
        counter.updated_at = self.now
        return True

    # --- ConsoleDatabase ------------------------------------------------------------------

    async def reachable(self) -> bool:
        return self.up

    async def session(self, token_hash: str) -> StoredSession | None:
        self._call("session")
        for s in self.sessions:
            if s.token_hash == token_hash:
                snapshot = SessionSnapshot(
                    kind=s.kind,
                    generation=s.generation,
                    account_generation=s.account.generation,
                    revoked=s.revoked is not None,
                    idle_expires_at=s.idle_expires_at,
                    absolute_expires_at=s.absolute_expires_at,
                    account_status=s.account.status,
                    must_change_password=s.account.must_change,
                    reviewer=ReviewerStanding.JUDGED_BY_GATEWAY,
                    now=self.now,
                )
                return StoredSession(s.session_id, s.account.account_id, s.account.login, snapshot)
        return None

    async def extend(self, session_id: uuid.UUID, idle_seconds: int) -> datetime | None:
        self._call("extend")
        [session] = [s for s in self.sessions if s.session_id == session_id]
        self.extended.append(session_id)
        moved = min(self.now + timedelta(seconds=idle_seconds), session.absolute_expires_at)
        interval = timedelta(seconds=SESSION_EXTENSION_INTERVAL_SECONDS)
        if session.revoked is not None or moved < session.idle_expires_at + interval:
            return None
        session.idle_expires_at = moved
        return moved

    async def sign_out(self, session_id: uuid.UUID, correlation_id: uuid.UUID) -> None:
        self._call("sign_out")
        for session in self.sessions:
            if session.session_id == session_id and session.revoked is None:
                session.revoked = "SIGN_OUT"
                self._event("session.revoked", "SIGN_OUT", session.account)

    async def look_up(self, login: str, keys: ThrottleKeys) -> Lookup:
        self._call("look_up")
        found = self.accounts.get(login)
        key = keys.unknown_login if found is None else keys.account
        waiting = None
        if self._blocked("account", key):
            waiting = SignInReason.ACCOUNT_WAIT
        elif self._blocked("source", keys.source):
            waiting = SignInReason.SOURCE_WAIT
        failures = self.counters.get(("account", key), Counter()).failures
        row = None
        if found is not None:
            row = AccountRow(
                account_id=found.account_id,
                tenant_id=found.tenant_id,
                password_hash=found.password_hash,
                generation=found.generation,
                active=found.status is AccountStatus.ACTIVE,
            )
        return Lookup(row, key, failures >= HARD_STOP_FAILURES, waiting)

    async def record_failure(self, failure: Failure, correlation_id: uuid.UUID) -> bool:
        self._call("record_failure")
        cap = HARD_STOP_FAILURES if failure.verified else UNVERIFIED_FAILURES_CAP
        blocked = None
        if not self._count(
            "source",
            failure.source_key,
            SOURCE_FAILURE_LIMIT,
            UNVERIFIED_FAILURES_CAP,
            SOURCE_WINDOW_SECONDS,
        ):
            blocked = SignInReason.SOURCE_WAIT
        elif failure.account_key is not None and not self._count(
            "account", failure.account_key, ACCOUNT_FAILURE_LIMIT, cap, None
        ):
            blocked = SignInReason.ACCOUNT_WAIT
        kind = "sign_in.failed" if blocked is None else "sign_in.throttled"
        reason = failure.reason if blocked is None else blocked
        self.events.append(Event(kind, reason.value, failure.account_id, failure.tenant_id))
        return blocked is None

    async def record_waiting(
        self, lookup: Lookup, reason: SignInReason, correlation_id: uuid.UUID
    ) -> None:
        self._call("record_waiting")
        self._event("sign_in.throttled", reason.value, lookup.account)

    async def sign_in(
        self, request: SignIn, lifetime: Lifetime, correlation_id: uuid.UUID
    ) -> SessionKind | SignInReason:
        self._call("sign_in")
        [account] = [
            a for a in self.accounts.values() if a.account_id == request.account.account_id
        ]
        if (account.generation, account.password_hash) != (
            request.account.generation,
            request.account.password_hash,
        ):
            return SignInReason.CREDENTIALS_CHANGED
        if account.status is not AccountStatus.ACTIVE:
            return SignInReason.ACCOUNT_DISABLED
        if account.temporary_expires_at is not None and account.temporary_expires_at <= self.now:
            return SignInReason.TEMPORARY_EXPIRED
        if ("account", request.account_key) in self.counters:
            self.counters["account", request.account_key] = Counter(updated_at=self.now)
        for session in self.sessions:
            if session.token_hash in request.presented_hashes and session.revoked is None:
                session.revoked = "ROTATED"
        kind = SessionKind.PASSWORD_CHANGE if account.must_change else SessionKind.FULL
        self._open(account, request.token_hash, kind, lifetime)
        reason = "FULL_SESSION" if kind is SessionKind.FULL else "PASSWORD_CHANGE_SESSION"
        self._event("sign_in.succeeded", reason, account)
        return kind

    def _open(
        self, account: FakeAccount, hashed: str, kind: SessionKind, lifetime: Lifetime
    ) -> None:
        absolute = self.now + timedelta(seconds=lifetime.absolute_seconds)
        idle = min(self.now + timedelta(seconds=lifetime.idle_seconds), absolute)
        self.sessions.append(FakeSession(account, hashed, kind, account.generation, idle, absolute))

    async def replace_hash(self, account_id: uuid.UUID, verified: str, new: str) -> None:
        self._call("replace_hash")
        for account in self.accounts.values():
            if account.account_id == account_id and account.password_hash == verified:
                account.password_hash = new

    async def password_hash(self, account_id: uuid.UUID) -> str | None:
        self._call("password_hash")
        [found] = [a.password_hash for a in self.accounts.values() if a.account_id == account_id]
        return found

    async def change_password(
        self, change: PasswordChange, lifetime: Lifetime, correlation_id: uuid.UUID
    ) -> bool:
        self._call("change_password")
        [account] = [a for a in self.accounts.values() if a.account_id == change.account_id]
        if account.generation != change.generation:
            return False
        account.password_hash = change.password_hash
        account.must_change = False
        account.temporary_expires_at = None
        account.generation += 1
        for session in self.sessions:
            if session.account is account and session.revoked is None:
                session.revoked = "PASSWORD_CHANGED"
        self._open(account, change.token_hash, SessionKind.FULL, lifetime)
        self._event("password.changed", "PASSWORD_CHANGED", account)
        return True


class FakeGateway:
    """Answers with one fixed reviewer, or with what the test sets."""

    def __init__(self) -> None:
        self.answer: GatewaySession | SessionEnded | Exception = gateway_session()
        self.tokens: list[str] = []

    async def session(self, session_token: str) -> GatewaySession | SessionEnded:
        self.tokens.append(session_token)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def gateway_session(reviewer: str = "reviewer-alice", tenant: str = "Acme") -> GatewaySession:
    return GatewaySession(
        tenant=GatewayTenant(slug="acme", name=tenant),
        reviewer=GatewayReviewer(name=reviewer),
        tools=["payments.refund"],
    )
