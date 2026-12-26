"""The console's collaborators for the unit tests of TASK-042: a store in memory, a hasher
that only counts, and a gateway.

`MemoryDatabase` follows the rules of `agentguard.console.store` with a clock that the test
moves. It shows what the console does with a store that keeps its word; that the real
statements keep it is shown against PostgreSQL in `tests/integration/test_console_sessions.py`
and `test_console_races.py`.
"""

import base64
import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta

from argon2.exceptions import VerifyMismatchError
from pydantic import BaseModel

from agentguard.console.confirmation import Verb
from agentguard.console.gateway import (
    Decision,
    GatewayApproval,
    GatewayOverview,
    GatewayQueue,
    GatewayReviewer,
    GatewaySession,
    GatewayTenant,
    Refused,
    SessionEnded,
)
from agentguard.console.passwords import Passwords
from agentguard.console.session import token_hash
from agentguard.console.store import (
    AccountRow,
    ChangeOutcome,
    Failure,
    Lifetime,
    Lookup,
    PasswordChange,
    PasswordCheck,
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

    def _by_id(self, account_id: uuid.UUID) -> FakeAccount:
        [found] = [a for a in self.accounts.values() if a.account_id == account_id]
        return found

    def _password_blocked(self, key: str) -> SignInReason | None:
        if self._blocked("account", key):
            return SignInReason.ACCOUNT_WAIT
        failures = self.counters.get(("account", key), Counter()).failures
        return SignInReason.HARD_STOPPED if failures >= HARD_STOP_FAILURES else None

    async def password_check(self, account_id: uuid.UUID, account_key: str) -> PasswordCheck | None:
        self._call("password_check")
        return PasswordCheck(
            self._by_id(account_id).password_hash, self._password_blocked(account_key)
        )

    async def record_wrong_password(
        self, account_id: uuid.UUID, account_key: str, correlation_id: uuid.UUID
    ) -> bool:
        self._call("record_wrong_password")
        counted = self._count(
            "account", account_key, ACCOUNT_FAILURE_LIMIT, HARD_STOP_FAILURES, None
        )
        reason = SignInReason.WRONG_PASSWORD if counted else SignInReason.ACCOUNT_WAIT
        self._event("password.refused", reason.value, self._by_id(account_id))
        return counted

    async def record_password_blocked(
        self, account_id: uuid.UUID, reason: SignInReason, correlation_id: uuid.UUID
    ) -> None:
        self._call("record_password_blocked")
        self._event("password.refused", reason.value, self._by_id(account_id))

    async def change_password(
        self, change: PasswordChange, lifetime: Lifetime, correlation_id: uuid.UUID
    ) -> ChangeOutcome:
        self._call("change_password")
        account = self._by_id(change.account_id)
        if account.generation != change.generation:
            return ChangeOutcome.SESSION_ENDED
        if self._password_blocked(change.account_key) is not None:
            return ChangeOutcome.BLOCKED
        if ("account", change.account_key) in self.counters:
            self.counters["account", change.account_key] = Counter(updated_at=self.now)
        account.password_hash = change.password_hash
        account.must_change = False
        account.temporary_expires_at = None
        account.generation += 1
        for session in self.sessions:
            if session.account is account and session.revoked is None:
                session.revoked = "PASSWORD_CHANGED"
        self._open(account, change.token_hash, SessionKind.FULL, lifetime)
        self._event("password.changed", "PASSWORD_CHANGED", account)
        return ChangeOutcome.CHANGED


def _given[Found](answer: Found | Exception) -> Found:
    if isinstance(answer, Exception):
        raise answer
    return answer


class FakeGateway:
    """Answers with one fixed reviewer and one pending approval, or with what the test sets."""

    def __init__(self) -> None:
        self.answer: GatewaySession | SessionEnded | Exception = gateway_session()
        self.overview_answer: GatewayOverview | SessionEnded | Exception = gateway_overview()
        self.queue_answer: GatewayQueue | SessionEnded | Refused | Exception = gateway_queue()
        self.approval_answer: GatewayApproval | SessionEnded | Refused | Exception = (
            gateway_approval()
        )
        self.decide_answer: Decision | SessionEnded | Refused | Exception = Decision.SENT
        self.after_decide: GatewayApproval | None = None
        self.tokens: list[str] = []
        self.calls: list[tuple[str, object]] = []

    def _called(self, name: str, session_token: str, argument: object = None) -> None:
        self.tokens.append(session_token)
        self.calls.append((name, argument))

    async def session(self, session_token: str) -> GatewaySession | SessionEnded:
        self._called("session", session_token)
        return _given(self.answer)

    async def overview(self, session_token: str) -> GatewayOverview | SessionEnded:
        self._called("overview", session_token)
        return _given(self.overview_answer)

    async def queue(
        self, session_token: str, after: str | None
    ) -> GatewayQueue | SessionEnded | Refused:
        self._called("queue", session_token, after)
        return _given(self.queue_answer)

    async def approval(
        self, session_token: str, approval_id: uuid.UUID
    ) -> GatewayApproval | SessionEnded | Refused:
        self._called("approval", session_token, approval_id)
        return _given(self.approval_answer)

    async def decide(
        self,
        session_token: str,
        approval_id: uuid.UUID,
        verb: Verb,
        request_id: uuid.UUID,
        args_fingerprint: str,
    ) -> Decision | SessionEnded | Refused:
        """Records the one `POST`; `after_decide`, if set, is what the next reads return."""
        self._called("decide", session_token, (approval_id, verb, request_id, args_fingerprint))
        if self.after_decide is not None:
            self.approval_answer = self.after_decide
        return _given(self.decide_answer)

    @property
    def decisions(self) -> list[object]:
        return [argument for name, argument in self.calls if name == "decide"]


# --- the gateway's answers ----------------------------------------------------------------

ORDER_ID = uuid.UUID("0a1b2c3d-0000-4000-8000-000000000001")
APPROVAL_ID = uuid.UUID("11111111-0000-4000-8000-000000000001")
REQUEST_ID = uuid.UUID("22222222-0000-4000-8000-000000000001")


def _json(value: object) -> str:
    return value.isoformat() if isinstance(value, datetime) else str(value)


def made[Body: BaseModel](model: type[Body], values: dict[str, object]) -> Body:
    """Through JSON, as the console gets it: the strict models refuse anything else."""
    return model.model_validate_json(json.dumps(values, default=_json))


def action(amount_minor: int = 6000, currency: str = "EUR") -> dict[str, object]:
    return {
        "order_id": ORDER_ID,
        "order_label": str(ORDER_ID)[:8],
        "amount_minor": amount_minor,
        "currency": currency,
    }


def gateway_overview(**changes: object) -> GatewayOverview:
    values: dict[str, object] = {
        "pending": 2,
        "decided_last_24h": {"SUCCEEDED": 3, "REJECTED": 1},
        "needs_operator": 0,
        "observed_at": START,
    }
    return made(GatewayOverview, values | changes)


def queue_item(number: int = 1, minutes: float = 14, **changes: object) -> dict[str, object]:
    values: dict[str, object] = {
        "approval_id": uuid.UUID(int=APPROVAL_ID.int + number - 1),
        "request_id": uuid.UUID(int=REQUEST_ID.int + number - 1),
        "action": action(),
        "customer": {"name": "Ana Ruiz"},
        "expires_at": START + timedelta(minutes=minutes),
    }
    return values | changes


def gateway_queue(
    *items: dict[str, object], next_cursor: str | None = None, empty: bool = False
) -> GatewayQueue:
    return made(
        GatewayQueue,
        {
            "items": [] if empty else list(items) or [queue_item()],
            "next_cursor": next_cursor,
            "observed_at": START,
        },
    )


def gateway_approval(**changes: object) -> GatewayApproval:
    """€60 asked for an order with €20 refunded and €10 reserved, and 14 minutes to decide."""
    requested = START - timedelta(minutes=1)
    values: dict[str, object] = {
        "approval_id": APPROVAL_ID,
        "request_id": REQUEST_ID,
        "args_fingerprint": "ab" * 32,
        "agent": {"name": "support-bot"},
        "tool": {"id": "refund.create", "version": 1},
        "action": action(),
        "customer": {"name": "Ana Ruiz", "in_agent_scope": True},
        "order": {"total_minor": 25000, "refunded_minor": 2000, "currency": "EUR"},
        "policy": {
            "version": 3,
            "rule_id": "refund-require-approval",
            "status": "published",
            "sha256": "cd" * 32,
        },
        "scale": {
            "currency": "EUR",
            "automatic_limit_minor": 5000,
            "approval_limit_minor": 20000,
        },
        "reason_code": "REFUND_NEEDS_APPROVAL",
        "approval_status": "PENDING",
        "request_state": "PENDING_APPROVAL",
        "requested_at": requested,
        "expires_at": START + timedelta(minutes=14),
        "observed_at": START,
        "approval_window_seconds": 900,
        "cumulative": {
            "at_request": {"amount_minor": 8500, "observed_at": requested},
            "now": {
                "refunded_before_minor": 2000,
                "in_flight_before_minor": 1000,
                "own_minor": 6000,
                "total_minor": 9000,
                "observed_at": START,
            },
        },
        "decided": None,
        "outcome_reason_code": None,
        "events": [
            {"event": "action.requested", "at": requested, "reason_code": None},
            {
                "event": "action.approval_requested",
                "at": requested,
                "reason_code": "REFUND_NEEDS_APPROVAL",
            },
        ],
        "missing": {"decided.channel": "NOT_RECORDED"},
    }
    return made(GatewayApproval, values | changes)


def gateway_session(reviewer: str = "reviewer-alice", tenant: str = "Acme") -> GatewaySession:
    return GatewaySession(
        tenant=GatewayTenant(slug="acme", name=tenant),
        reviewer=GatewayReviewer(name=reviewer),
        tools=["payments.refund"],
    )
